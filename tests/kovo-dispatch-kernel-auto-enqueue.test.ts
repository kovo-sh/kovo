/**
 * Kernel-lane auto-merge contract: an R3-05 implement job (`kernelReview: true, autoMerge: true`) runs the
 * pre-gate oxfmt first, then the kernel review chain and the pre-enqueue check concurrently; the merge /
 * merge-train enqueue happens ONLY when both pass. A failing or throwing review fails closed (no merge, no
 * `mergePending`); `autoMerge: false` never runs the pre-enqueue check nor enqueues.
 * Drives the real job-done hook (`runJobDoneWithResume`) against a hermetic temp git repo; the pre-enqueue
 * check runs in-thread (`preEnqueueWithHeads`) so the injected git observes it.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const kd = await load('scripts/kovo-dispatch.mjs')
const rs = await load('scripts/lib/kovo-dispatch-results.mjs')

const ov = await load('scripts/lib/kovo-dispatch-kernel-overlap.mts')
const kg = await load('scripts/lib/kovo-dispatch-kernel-guard.mjs')

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'ae-test',
  GIT_AUTHOR_EMAIL: 'ae@test.local',
  GIT_COMMITTER_NAME: 'ae-test',
  GIT_COMMITTER_EMAIL: 'ae@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const KERNEL_FILE = 'src/server/evidence-provenance.ts'

type Review = { ok: boolean; detail?: string; skipped?: boolean }
type GitResult = { code: number; stdout: string }

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main + agents/feat one commit ahead touching a kernel file; repo stays checked out on the branch (clean). */
function setup(t: TestContext) {
  const repo = tmp(t, 'kovo-ae-repo-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'agents/feat')
  mkdirSync(dirname(join(repo, KERNEL_FILE)), { recursive: true })
  writeFileSync(join(repo, KERNEL_FILE), 'export const v = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'feat')
  return { repo, base }
}

/**
 * Run the real job-done hook for one R3-05 implement job. `seen` records the gate order: `oxfmt` (pre-gate),
 * `review`, `pre-enqueue` (the pre-enqueue check's first git probe), `merge` (merge-stream spawn).
 */
async function jobDone(
  t: TestContext,
  opts: {
    review: () => Review
    autoMerge: boolean
    deferMerge: boolean
    kernelLane?: boolean
    /** Red pre-review guard + failing concurrent check; the job-done flake recheck answers `recheck`. */
    preReviewRed?: { recheck: 'recovered' | 'still-failing' }
  },
) {
  const s = setup(t)
  const dir = tmp(t, 'kovo-ae-ctx-')
  const resultsDir = join(dir, 'results')
  mkdirSync(resultsDir)
  const ctxJob = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    baseSha: s.base,
    localWorktree: s.repo,
    out: null,
    autoMerge: opts.autoMerge,
    deferMerge: opts.deferMerge,
    kernelReview: true,
    kernelLane: opts.kernelLane ?? true,
    kernelReviewMode: 'sync', // the synchronous reviewer chain (--sync-kernel-review)
    allowKernel: true,
  }
  const ctxFile = join(dir, 'ctx.json')
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: s.repo, resultsDir, jobs: { feat: ctxJob } }))
  const seen: string[] = []
  const err: string[] = []
  const git = (cwd: string, args: string[], timeout?: number): GitResult => {
    // First probe of the pre-enqueue check: resolve main to merge the branch onto it.
    if (args.join(' ') === 'rev-parse --verify --quiet refs/heads/main^{commit}')
      seen.push('pre-enqueue')
    return rs.defaultGit(cwd, args, timeout)
  }
  const spawn = (cmd: string, args: string[]) => {
    seen.push(`spawn:${[cmd, ...args].join(' ')}`)
    return { status: 0, stdout: 'MERGED agents/feat\n', stderr: '' }
  }
  const run = kd.runJobDoneWithResume(['--ctx', ctxFile], {
    env: { ...GIT_ENV, JOB_NAME: 'feat', JOB_EXIT: '0' },
    stderr: { write: (l: string) => err.push(l) },
    preGateOxfmt: () => seen.push('oxfmt'),
    runKernelReview: () => {
      seen.push('review')
      return opts.review()
    },
    git,
    spawnSync: spawn,
    startPreEnqueue: async (job: unknown, d: unknown) => {
      if (!opts.preReviewRed) return ov.preEnqueueWithHeads(job, d)
      seen.push('pre-enqueue')
      const h = ov.branchHead(rs.defaultGit, s.repo, 'agents/feat')
      return { pre: RED_PRE, headStart: h, headEnd: h, startedAt: 0, finishedAt: 1 }
    },
    ...(opts.preReviewRed && {
      preReviewGuard: () => ({ ...RED_PRE, selection: 'kernel-fast-guard: pre-review' }),
      recheckPreEnqueueFlake: (_job: unknown, pre: { failedFiles: string[] }) => {
        seen.push('flake-recheck')
        const { recheck } = opts.preReviewRed!
        return { kind: recheck, files: pre.failedFiles, detail: 'still red' }
      },
    }),
  })
  const resultFile = join(resultsDir, 'feat.json')
  const readResult = () =>
    existsSync(resultFile) ? JSON.parse(readFileSync(resultFile, 'utf8')) : null
  return { run, seen, err, readResult }
}

const enqueued = (seen: string[]) => seen.some(s => s.startsWith('spawn:'))
const RED_PRE = {
  ok: false,
  reason: 'fast-test',
  detail: '  FAIL tests/flaky.test.ts (1 failed)',
  failedFiles: ['tests/flaky.test.ts'],
  firstError: 'timed out',
  elapsedMs: 1,
  selected: 1,
  deferredBuild: 0,
  selection: 'scoped',
}

describe('kovo-dispatch kernel lane: auto-merge enqueues only after a passing R3-05 chain', () => {
  for (const deferMerge of [true, false]) {
    test(`(1) failing review -> exit 1, no merge/enqueue (deferMerge=${deferMerge})`, async t => {
      const h = await jobDone(t, {
        review: () => ({ ok: false, detail: 'kernel-review-failed' }),
        autoMerge: true,
        deferMerge,
      })
      assert.equal(await h.run, 0)
      const result = h.readResult()
      assert.equal(result.exit, 1)
      assert.equal(result.detail, 'kernel-review-failed')
      assert.equal(result.mergePending, undefined, 'never queued for the merge train')
      assert.equal(result.merge, null)
      assert.deepEqual(h.seen, ['oxfmt', 'pre-enqueue', 'review'], 'concurrent check, then stop')
      assert.doesNotMatch(h.err.join(''), /MERGE_DEFERRED|MERGE_START/)
    })
  }

  test('(2) throwing review fails closed: hook rejects, no result file, no enqueue', async t => {
    const h = await jobDone(t, {
      review: () => {
        throw new Error('reviewer spawn exploded')
      },
      autoMerge: true,
      deferMerge: true,
    })
    await assert.rejects(h.run, /reviewer spawn exploded/)
    // A missing result file settles as `job-done-hook-failed` (exit 1) and the merge train is never called.
    assert.equal(h.readResult(), null)
    assert.deepEqual(h.seen, ['oxfmt', 'pre-enqueue', 'review'])
    assert.equal(enqueued(h.seen), false)
  })

  for (const review of [{ ok: true }, { ok: true, skipped: true }] as Review[]) {
    const label = review.skipped ? '(4) skipped (format-equivalent) review' : '(3) passing review'
    test(`${label} -> pre-enqueue check, then deferred merge (mergePending)`, async t => {
      const h = await jobDone(t, { review: () => review, autoMerge: true, deferMerge: true })
      assert.equal(await h.run, 0)
      const result = h.readResult()
      assert.equal(result.exit, 0, h.err.join(''))
      assert.equal(result.mergePending, true)
      assert.deepEqual(h.seen, ['oxfmt', 'pre-enqueue', 'review'])
      assert.match(h.err.join(''), /MERGE_DEFERRED job=feat branch=agents\/feat/)
    })

    test(`${label} -> pre-enqueue check, then fails closed without a merge train (deferMerge=false)`, async t => {
      const h = await jobDone(t, { review: () => review, autoMerge: true, deferMerge: false })
      await assert.rejects(h.run, /no merge train/)
      assert.equal(h.readResult(), null, 'no result file: settles as job-done-hook-failed')
      assert.deepEqual(h.seen, ['oxfmt', 'pre-enqueue', 'review'])
      assert.equal(enqueued(h.seen), false)
    })
  }

  test('non-lane review job (kernelLane=false): serial review gates pre-gate oxfmt + enqueue', async t => {
    const failing = await jobDone(t, {
      review: () => ({ ok: false, detail: 'kernel-review-failed' }),
      autoMerge: true,
      deferMerge: true,
      kernelLane: false,
    })
    assert.equal(await failing.run, 0)
    assert.deepEqual(failing.seen, ['review'])
    assert.equal(failing.readResult().mergePending, undefined)
    const passing = await jobDone(t, {
      review: () => ({ ok: true }),
      autoMerge: true,
      deferMerge: true,
      kernelLane: false,
    })
    assert.equal(await passing.run, 0)
    assert.deepEqual(passing.seen, ['review', 'oxfmt', 'pre-enqueue'])
    assert.equal(passing.readResult().mergePending, true)
  })

  for (const deferMerge of [true, false]) {
    test(`(5) autoMerge=false with a passing review never enqueues (deferMerge=${deferMerge})`, async t => {
      const h = await jobDone(t, {
        review: () => ({ ok: true }),
        autoMerge: false,
        deferMerge,
        kernelLane: false,
      })
      assert.equal(await h.run, 0)
      const result = h.readResult()
      assert.equal(result.exit, 0, h.err.join(''))
      assert.equal(result.mergePending, undefined)
      assert.equal(result.merge, null)
      assert.deepEqual(h.seen, ['review'], 'no pre-enqueue check, no merge spawn')
    })
  }
})

describe('kovo-dispatch kernel lane: a recovered pre-review flake still reviews and enqueues', () => {
  test('flake, then a recovered recheck -> R3-05 review runs once and the merge is queued', async t => {
    const h = await jobDone(t, {
      review: () => ({ ok: true }),
      autoMerge: true,
      deferMerge: true,
      preReviewRed: { recheck: 'recovered' },
    })
    assert.equal(await h.run, 0)
    const result = h.readResult()
    assert.equal(result.exit, 0, h.err.join(''))
    assert.equal(result.mergePending, true)
    assert.deepEqual(
      h.seen,
      ['oxfmt', 'pre-enqueue', 'flake-recheck', 'review'],
      'one recheck only',
    )
    assert.match(h.err.join(''), /PRE_REVIEW_FLAKE_RECOVERED job=feat files=tests\/flaky\.test\.ts/)
    assert.match(h.err.join(''), /MERGE_DEFERRED job=feat/)
  })

  test('confirmed failure -> no review, a typed pre-enqueue row auto-repair routes (never unknown)', async t => {
    const h = await jobDone(t, {
      review: () => ({ ok: true }),
      autoMerge: true,
      deferMerge: true,
      preReviewRed: { recheck: 'still-failing' },
    })
    assert.equal(await h.run, 0)
    const result = h.readResult()
    assert.deepEqual(
      [result.exit, result.detail, result.mergePending],
      [1, 'merge-failed', undefined],
    )
    assert.equal(result.merge.preEnqueueReason, 'fast-test')
    assert.deepEqual(rs.classifyMergeResult(result.merge), {
      repairable: true,
      reason: 'fast-test',
    })
    assert.deepEqual(h.seen, ['oxfmt', 'pre-enqueue', 'flake-recheck'], 'R3-05 never started')
    assert.match(h.err.join(''), /PRE_REVIEW_ABORT job=feat reason=fast-test/)
  })
})

describe('kovo-dispatch kernel lane: --target-branch landings need the R3-05 chain too (B-05)', () => {
  /** Real kernel guard over the hermetic repo (agents/feat touches KERNEL_FILE); manifest lists it. */
  function guard(t: TestContext, job: Record<string, unknown>) {
    const s = setup(t)
    const said: string[] = []
    let chainRan = false
    const deps = {
      repoRoot: s.repo,
      say: (l: string) => said.push(l),
      readFile: () => JSON.stringify({ files: [KERNEL_FILE] }),
    }
    const base = { stream: 'feat', mode: 'implement', branch: 'agents/feat', baseSha: s.base }
    const out = kg.runKernelGuardedPreMerge({ ...base, allowKernel: true, ...job }, deps, () => {
      chainRan = true
      return { ok: true }
    })
    return { out, said: said.join('\n'), chainRan }
  }

  test('--allow-kernel without --kernel-review on a target-branch landing -> KERNEL_REVIEW_REQUIRED', t => {
    const { out, said, chainRan } = guard(t, { autoMerge: false, landsOnTarget: true })
    assert.equal(out.ok, false)
    assert.equal(out.detail, `KERNEL_REVIEW_REQUIRED files=${KERNEL_FILE}`)
    assert.equal(chainRan, false, 'never reaches the pre-merge chain / fast-merge')
    assert.match(
      said,
      /KERNEL_REVIEW_REQUIRED files=\S+ job=feat branch=agents\/feat \(preserved; not enqueued\)/,
    )
  })

  test('target-branch landing on the R3-05 lane, or held, proceeds', t => {
    assert.equal(guard(t, { autoMerge: false, landsOnTarget: true, kernelLane: true }).out.ok, true)
    assert.equal(guard(t, { autoMerge: false, landsOnTarget: false }).out.ok, true)
  })
})
