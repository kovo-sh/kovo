/**
 * R3-05 overlap contract for the kovo-dispatch job-done hook: on an auto-merge implement job with a review
 * chain, the review and the pre-enqueue check start together (after the pre-gate oxfmt) and the branch is
 * enqueued ONLY when both pass on the same head. A reviewer-attested new head re-runs only the pre-enqueue
 * check on that head; any other head movement discards both results and re-runs them serially.
 * Drives the real `runJobDone` against a hermetic temp git repo; the last case runs the production
 * child-process pre-enqueue check (real git, real tsc / node --test children) beside a blocking reviewer child.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const rs = await load('scripts/lib/kovo-dispatch-results.mjs')
const ov = await load('scripts/lib/kovo-dispatch-kernel-overlap.mts')

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'ov-test',
  GIT_AUTHOR_EMAIL: 'ov@test.local',
  GIT_COMMITTER_NAME: 'ov-test',
  GIT_COMMITTER_EMAIL: 'ov@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const BRANCH = 'agents/feat'

type Review = { ok: boolean; detail?: string; head?: string | null }
type Pre =
  | { ok: true; elapsedMs: number; tests: number; truncatedTests: number; skipped?: string }
  | { ok: false; reason: 'tsc' | 'fast-test'; detail: string; elapsedMs: number }
type GitResult = { code: number; stdout: string }
type PreDeps = { git: (cwd: string, a: string[]) => GitResult; repoRoot: string }

const PASS: Pre = { ok: true, elapsedMs: 1, tests: 0, truncatedTests: 0 }
const TSC_FAIL: Pre = {
  ok: false,
  reason: 'tsc',
  detail: 'a.ts(1,1): error TS2322: nope',
  elapsedMs: 1,
}

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main + agents/feat (checked out, clean) one commit ahead; `files` land in the feat commit. */
function setup(
  t: TestContext,
  files: Record<string, string> = { 'src/a.ts': 'export const a = 1\n' },
) {
  const repo = tmp(t, 'kovo-ov-repo-')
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
  git('checkout', '-q', '-b', BRANCH)
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  git('add', '-A')
  git('commit', '-q', '-m', 'feat')
  const commit = (msg: string) => {
    git('commit', '-q', '--allow-empty', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  return { repo, base, git, commit }
}

type Repo = ReturnType<typeof setup>

/**
 * Real job-done hook for one auto-merge review job. `review(n)` / `pre(n)` script the n-th call; events
 * record `<kind>:start:<n>` / `<kind>:end:<n>` plus `merge` (the merge-stream spawn = the enqueue).
 */
async function jobDone(
  t: TestContext,
  s: Repo,
  opts: {
    review: (n: number) => Promise<Review> | Review
    pre?: (n: number) => Promise<Pre> | Pre
    real?: boolean
  },
) {
  const dir = tmp(t, 'kovo-ov-ctx-')
  const resultsDir = join(dir, 'results')
  mkdirSync(resultsDir)
  const ctxJob = {
    stream: 'feat',
    mode: 'implement',
    branch: BRANCH,
    baseSha: s.base,
    localWorktree: s.repo,
    out: null,
    autoMerge: true,
    deferMerge: false,
    kernelReview: true,
    kernelLane: true,
    allowKernel: true,
  }
  const ctxFile = join(dir, 'ctx.json')
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: s.repo, resultsDir, jobs: { feat: ctxJob } }))
  const events: string[] = []
  const err: string[] = []
  const preHeads: (string | null)[] = []
  let reviews = 0
  let pres = 0
  const startPreEnqueue = async (job: { branch: string }, d: PreDeps) => {
    const n = ++pres
    events.push(`pre:start:${n}`)
    const startedAt = Date.now()
    const headStart = ov.branchHead(d.git, d.repoRoot, job.branch)
    preHeads.push(headStart)
    const pre = await opts.pre!(n)
    const headEnd = ov.branchHead(d.git, d.repoRoot, job.branch)
    events.push(`pre:end:${n}`)
    return { pre, headStart, headEnd, startedAt, finishedAt: Date.now() }
  }
  const code = await rs.runJobDone(['--ctx', ctxFile], {
    env: { ...GIT_ENV, JOB_NAME: 'feat', JOB_EXIT: '0' },
    stderr: { write: (l: string) => err.push(l) },
    preGateOxfmt: () => events.push('oxfmt'),
    runKernelReview: async () => {
      const n = ++reviews
      events.push(`review:start:${n}`)
      const r = await opts.review(n)
      events.push(`review:end:${n}`)
      return r
    },
    git: rs.defaultGit,
    spawnSync: () => {
      events.push('merge')
      return { status: 0, stdout: `MERGED ${BRANCH}\n`, stderr: '' }
    },
    ...(opts.real ? {} : { startPreEnqueue }),
  })
  assert.equal(code, 0)
  const resultFile = join(resultsDir, 'feat.json')
  const result = existsSync(resultFile) ? JSON.parse(readFileSync(resultFile, 'utf8')) : null
  const merges = events.filter(e => e === 'merge').length
  return { result, events, merges, log: err.join(''), preHeads, reviews: () => reviews }
}

const at = (events: string[], e: string) => {
  const i = events.indexOf(e)
  assert.ok(i >= 0, `${e} missing from ${events.join(',')}`)
  return i
}

describe('kovo-dispatch R3-05: kernel review overlaps the pre-enqueue check', () => {
  test('both pass -> started together after oxfmt, enqueued exactly once, overlap logged', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      review: async () => (await delay(80), { ok: true }),
      pre: async () => (await delay(50), PASS),
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.merges, 1, h.events.join(','))
    assert.equal(h.events[0], 'oxfmt')
    const firstEnd = Math.min(at(h.events, 'review:end:1'), at(h.events, 'pre:end:1'))
    assert.ok(at(h.events, 'review:start:1') < firstEnd && at(h.events, 'pre:start:1') < firstEnd)
    assert.ok(at(h.events, 'merge') > at(h.events, 'review:end:1'))
    const m = h.log.match(
      /KERNEL_REVIEW_OVERLAP job=feat review_ms=(\d+) pre_enqueue_ms=(\d+) saved_ms=(\d+)/,
    )
    assert.ok(m, h.log)
    assert.ok(Number(m[3]) >= 30, `saved_ms=${m[3]} (pre ran inside the review window)`)
    assert.doesNotMatch(h.log, /_RERUN/)
  })

  test('review fails + pre-enqueue passes -> no enqueue, review detail', async t => {
    const h = await jobDone(t, setup(t), {
      review: () => ({ ok: false, detail: 'kernel-review-failed' }),
      pre: () => PASS,
    })
    assert.deepEqual(
      [h.result.exit, h.result.detail, h.result.merge, h.merges],
      [1, 'kernel-review-failed', null, 0],
    )
  })

  test('review passes + pre-enqueue fails -> no enqueue, merge-failed row for --auto-repair', async t => {
    const h = await jobDone(t, setup(t), { review: () => ({ ok: true }), pre: () => TSC_FAIL })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'merge-failed', 0])
    assert.equal(h.result.merge.exit, 1)
    assert.match(h.result.merge.line, /pre-enqueue: FAIL reason=tsc/)
    assert.match(h.result.merge.summary, /FAILED_PHASES=typecheck/)
  })

  test('both fail -> no enqueue; the kernel review detail wins, the pre-enqueue failure is still reported', async t => {
    const h = await jobDone(t, setup(t), {
      review: () => ({ ok: false, detail: 'kernel-review-failed' }),
      pre: () => TSC_FAIL,
    })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'kernel-review-failed', 0])
    assert.match(h.result.merge.line, /pre-enqueue: FAIL reason=tsc/)
  })

  test('reviewer commits a new head -> pre-enqueue re-runs on that head before the single enqueue', async t => {
    const s = setup(t)
    const head0 = s.git('rev-parse', 'HEAD')
    let reviewed = ''
    const h = await jobDone(t, s, {
      review: async () => {
        await delay(40)
        reviewed = s.commit('review: pin fp case\n\nReviewed-by: claude-opus-5-5 fp-case')
        return { ok: true, head: reviewed }
      },
      pre: async () => (await delay(10), PASS),
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.reviews(), 1, 'the review is not repeated')
    assert.deepEqual(h.preHeads, [head0, reviewed])
    assert.ok(at(h.events, 'pre:start:2') > at(h.events, 'review:end:1'))
    assert.ok(at(h.events, 'merge') > at(h.events, 'pre:end:2'))
    assert.equal(h.merges, 1)
    assert.match(h.log, /KERNEL_REVIEW_OVERLAP_RERUN job=feat mode=pre-enqueue review_head=/)
  })

  test('a re-run pre-enqueue failure on the reviewer head blocks the enqueue', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      review: () => ({ ok: true, head: s.commit('review: fix') }),
      pre: n => (n === 1 ? PASS : TSC_FAIL),
    })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'merge-failed', 0])
  })

  test('head moves mid-flight without a review attestation -> both discarded, serial re-run', async t => {
    const s = setup(t)
    let moved = ''
    const h = await jobDone(t, s, {
      review: async n => (n === 1 ? (await delay(60), { ok: true }) : { ok: true }),
      pre: async n => {
        if (n === 1) moved = s.commit('foreign: head moved under the checks')
        return PASS
      },
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.reviews(), 2, 'review re-runs serially')
    assert.ok(at(h.events, 'review:start:2') > at(h.events, 'pre:end:1'))
    assert.ok(
      at(h.events, 'pre:start:2') > at(h.events, 'review:end:2'),
      'serial: pre after review',
    )
    assert.equal(h.preHeads[1], moved)
    assert.equal(h.merges, 1)
    assert.match(h.log, /KERNEL_REVIEW_OVERLAP_RERUN job=feat mode=serial/)
  })

  test('a serial re-run review failure never enqueues', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      review: n => (n === 1 ? { ok: true } : { ok: false, detail: 'kernel-review-failed' }),
      pre: n => (n === 1 && s.commit('foreign'), PASS),
    })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'kernel-review-failed', 0])
  })

  /** Repo with a fake 700ms tsc (touches `marker` when set), a warm buildinfo and `tests/fixture.test.ts`. */
  function realFixture(t: TestContext, testBody: string, marker?: string) {
    const s = setup(t, {
      '.gitignore': 'node_modules\n.kovo/\n',
      'tsconfig.json': '{}\n',
      'src/a.ts': 'export const a = 1\n',
      'tests/fixture.test.ts': `import { test } from 'node:test'\n${testBody}\n`,
    })
    mkdirSync(join(s.repo, 'node_modules/typescript/bin'), { recursive: true })
    const touch = marker ? `require('node:fs').writeFileSync(${JSON.stringify(marker)}, '')\n` : ''
    writeFileSync(
      join(s.repo, 'node_modules/typescript/bin/tsc'),
      `${touch}setTimeout(() => {}, 700)\n`,
    )
    mkdirSync(join(s.repo, '.kovo'))
    writeFileSync(join(s.repo, '.kovo/tsc.tsbuildinfo'), '{}\n')
    return s
  }
  const block = (ms: number) =>
    assert.equal(spawnSync(process.execPath, ['-e', `setTimeout(() => {}, ${ms})`]).status, 0)

  test('realistic fixture: child-process pre-enqueue (real tsc + node --test) overlaps a blocking reviewer', async t => {
    const s = realFixture(t, "test('ok', () => {})")
    const h = await jobDone(t, s, {
      real: true,
      // A synchronous reviewer child blocks the main thread exactly like the production chain.
      review: () => {
        block(1200)
        return { ok: true }
      },
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.merges, 1)
    assert.match(h.log, /PRE_ENQUEUE_CHECK job=feat ok=1 elapsed_ms=\d+ tests=1/)
    const m = h.log.match(
      /KERNEL_REVIEW_OVERLAP job=feat review_ms=(\d+) pre_enqueue_ms=(\d+) saved_ms=(\d+)/,
    )
    assert.ok(m, h.log)
    t.diagnostic(m[0])
    assert.ok(
      Number(m[3]) >= 500,
      `saved_ms=${m[3]}: the child check ran during the blocking review`,
    )
  })

  test('reviewer worktree edits never reach the concurrent check: it checks the committed head bytes', async t => {
    const marker = join(tmp(t, 'kovo-ov-marker-'), 'tsc-started')
    const failing = "test('committed', () => { throw new Error('committed-head-bug') })"
    const s = realFixture(t, failing, marker)
    const fixture = join(s.repo, 'tests/fixture.test.ts')
    const h = await jobDone(t, s, {
      real: true,
      // Once the check is past its clean-tree probe (tsc started), the reviewer makes an in-flight edit in
      // the shared worktree that would mask the committed failure, then reverts it.
      review: () => {
        for (let i = 0; i < 200 && !existsSync(marker); i++) block(50)
        assert.ok(existsSync(marker), 'pre-enqueue tsc never started')
        writeFileSync(fixture, "import { test } from 'node:test'\ntest('masked', () => {})\n")
        block(1200)
        s.git('checkout', '--', 'tests/fixture.test.ts')
        return { ok: true }
      },
    })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'merge-failed', 0], h.log)
    assert.match(h.log, /PRE_ENQUEUE_FAIL job=feat reason=fast-test/)
    const worktrees = s.git('worktree', 'list', '--porcelain').split('\n')
    assert.equal(worktrees.filter(l => l.startsWith('worktree ')).length, 1, 'snapshot removed')
  })
})
