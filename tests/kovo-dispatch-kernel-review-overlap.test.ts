/**
 * R3-05 overlap contract for the kovo-dispatch job-done hook: on an auto-merge implement job with a review
 * chain, the review and the pre-enqueue check start together (after the pre-gate oxfmt) and the branch is
 * enqueued ONLY when both pass on the same head. A reviewer-attested new head re-runs only the pre-enqueue
 * check on that head; any other head movement discards both results and re-runs them serially.
 * Drives the real `runJobDone` against a hermetic temp git repo, including the production child-process
 * pre-enqueue check with a typecheck child and the real fast-test runner beside a blocking reviewer child.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { PreEnqueueResult as Pre } from '../scripts/lib/pre-enqueue-check.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const rs = await load('scripts/lib/kovo-dispatch-results.mjs')
const ov = await load('scripts/lib/kovo-dispatch-kernel-overlap.mts')
const krv = await load('scripts/lib/kovo-dispatch-kernel-review.mjs')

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
type GitResult = { code: number; stdout: string }
type PreDeps = { git: (cwd: string, a: string[]) => GitResult; repoRoot: string }

const stats = { elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 'scoped' }
const PASS: Pre = { ...stats, ok: true, tsc: 'ok' }
const TSC_FAIL: Pre = {
  ...stats,
  ok: false,
  reason: 'tsc',
  detail: 'a.ts(1,1): error TS2322: nope',
  failedFiles: ['a.ts'],
  firstError: 'a.ts(1,1): error TS2322: nope',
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
 * record `<kind>:start:<n>` / `<kind>:end:<n>` plus `merge` (the deferred merge-train enqueue, `mergePending`).
 */
async function jobDone(
  t: TestContext,
  s: Repo,
  opts: {
    review: (n: number) => Promise<Review> | Review
    pre?: (n: number) => Promise<Pre> | Pre
    real?: boolean
    /** Remote job (`JOB_NODE`) whose worktree path may not exist yet (default: local, the repo checkout). */
    remote?: { localWorktree: string }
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
    localWorktree: opts.remote?.localWorktree ?? s.repo,
    out: null,
    autoMerge: true,
    postJobPool: 'local',
    deferMerge: true,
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
  const startPreEnqueue = async (job: { branch: string; localWorktree: string }, d: PreDeps) => {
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
    env: {
      ...GIT_ENV,
      KOVO_STATE_DIR: dir,
      JOB_NAME: 'feat',
      JOB_EXIT: '0',
      ...(opts.remote ? { JOB_NODE: 'w1' } : {}),
    },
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
  if (result?.mergePending === true) events.push('merge')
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

  test('serial re-run: a head that moves again after the serial review fails closed, never enqueues', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      // The serial review passes but a foreign commit lands before the serial check (no review attestation).
      review: n => (n === 2 && s.commit('foreign: second move'), { ok: true }),
      pre: n => (n === 1 && s.commit('foreign: first move'), PASS),
    })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'kernel-review-failed', 0])
    assert.equal(h.preHeads.length, 1, 'no serial check runs on an unreviewed head')
    assert.match(h.log, /KERNEL_REVIEW_OVERLAP_HEAD_MOVED job=feat review /)
  })

  test('serial re-run: a head that moves during the serial check fails closed, never enqueues', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      review: () => ({ ok: true }),
      pre: n => (s.commit(`foreign: move ${n}`), PASS),
    })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'kernel-review-failed', 0])
    assert.equal(h.reviews(), 2)
    assert.match(h.log, /KERNEL_REVIEW_OVERLAP_HEAD_MOVED job=feat pre-enqueue /)
  })

  test("serial re-run: the serial reviewer's own commit is checked on its head, then enqueued once", async t => {
    const s = setup(t)
    let reviewed = ''
    const h = await jobDone(t, s, {
      review: n => {
        if (n === 1) return { ok: true }
        reviewed = s.commit('review: pin fp case')
        return { ok: true, head: reviewed }
      },
      pre: n => (n === 1 && s.commit('foreign: first move'), PASS),
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.preHeads[1], reviewed)
    assert.equal(h.merges, 1)
  })

  test('a review-attested head that does not descend from the checked head is foreign -> serial', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      review: n => {
        if (n === 2) return { ok: true }
        // The branch is rewritten to a sibling commit (not a descendant) that the chain reports as its head.
        s.git('checkout', '-q', '--detach', s.base)
        const sibling = s.commit('rewritten history')
        s.git('checkout', '-q', '-B', BRANCH, sibling)
        return { ok: true, head: sibling }
      },
      pre: () => PASS,
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.reviews(), 2, 'the non-descendant head is re-reviewed serially')
    assert.match(h.log, /KERNEL_REVIEW_OVERLAP_RERUN job=feat mode=serial/)
    assert.doesNotMatch(h.log, /mode=pre-enqueue/)
  })

  /** Repo with a fake `tscMs` tsc (touches `marker` when set), a warm buildinfo and `tests/fixture.test.ts`. */
  function realFixture(t: TestContext, testBody: string, marker?: string, tscMs = 200) {
    const s = setup(t, {
      '.gitignore': 'node_modules\n.kovo/\n',
      'tsconfig.json': '{}\n',
      'src/a.ts': 'export const a = 1\n',
      'tests/fixture.test.ts': `import { test } from 'node:test'\n${testBody}\n`,
      'tests/QUARANTINE.json': readFileSync(join(REPO_ROOT, 'tests/QUARANTINE.json'), 'utf8'),
      'plans/STREAM-BACKLOG.md': readFileSync(join(REPO_ROOT, 'plans/STREAM-BACKLOG.md'), 'utf8'),
    })
    symlinkSync(join(REPO_ROOT, 'scripts'), join(s.repo, 'scripts'))
    s.git('add', 'scripts')
    s.git('commit', '-q', '--amend', '--no-edit')
    mkdirSync(join(s.repo, 'node_modules/typescript/bin'), { recursive: true })
    const touch = marker ? `require('node:fs').writeFileSync(${JSON.stringify(marker)}, '')\n` : ''
    writeFileSync(
      join(s.repo, 'node_modules/typescript/bin/tsc'),
      `${touch}setTimeout(() => {}, ${tscMs})\n`,
    )
    mkdirSync(join(s.repo, '.kovo'))
    writeFileSync(join(s.repo, '.kovo/tsc.tsbuildinfo'), '{}\n')
    return s
  }
  const block = (ms: number) =>
    assert.equal(spawnSync(process.execPath, ['-e', `setTimeout(() => {}, ${ms})`]).status, 0)

  test('the child-process scratch merge checks current main during a blocking review', async t => {
    const s = realFixture(
      t,
      [
        "import assert from 'node:assert/strict'",
        "import { readFileSync } from 'node:fs'",
        "test('sees main', () => assert.equal(readFileSync(new URL('../main-only.txt', import.meta.url), 'utf8'), 'new'))",
      ].join('\n'),
      undefined,
      700, // a check long enough to measurably overlap the 1200ms blocking review (saved_ms >= 500)
    )
    const main = join(tmp(t, 'kovo-ov-main-'), 'wt')
    s.git('worktree', 'add', '-q', main, 'main')
    writeFileSync(join(main, 'main-only.txt'), 'new')
    s.git('-C', main, 'add', 'main-only.txt')
    s.git('-C', main, 'commit', '-q', '-m', 'advance main')
    s.git('worktree', 'remove', main)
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
    assert.match(h.log, /PRE_ENQUEUE_CHECK job=feat ok=1 selected=1 elapsed_ms=\d+ tsc=ok/)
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

  // Each case owns its temp repo + state dir; the checks run in child processes, so they overlap even while a
  // sibling's synchronous reviewer blocks the event loop. The saved_ms timing cases above stay serial.
  describe('real pre-enqueue checks (independent repos)', { concurrency: true }, () => {
    test('remote job: a worktree the review chain attaches mid-review still gets the warm tsc check', async t => {
      const marker = join(tmp(t, 'kovo-ov-marker-'), 'tsc-started')
      const s = realFixture(t, "test('ok', () => {})", marker)
      rmSync(join(s.repo, '.kovo'), { recursive: true })
      const wt = join(tmp(t, 'kovo-ov-remote-wt-'), 'wt')
      const h = await jobDone(t, s, {
        real: true,
        remote: { localWorktree: wt },
        // Like ensureWorktree: the remote job's worktree (+ warm buildinfo) appears only during the review.
        review: () => {
          block(1200)
          s.git('checkout', '-q', '--detach')
          s.git('worktree', 'add', '-q', wt, BRANCH)
          mkdirSync(join(wt, '.kovo'))
          writeFileSync(join(wt, '.kovo/tsc.tsbuildinfo'), '{}\n')
          return { ok: true }
        },
      })
      assert.equal(h.result.exit, 0, h.log)
      assert.equal(h.merges, 1)
      assert.ok(existsSync(marker), `tsc never ran on the remote job: ${h.log}`)
      assert.match(
        h.log,
        /KERNEL_REVIEW_OVERLAP_RERUN job=feat mode=pre-enqueue warm_buildinfo=available/,
      )
      assert.match(h.log, /PRE_ENQUEUE_CHECK job=feat ok=1 selected=1 elapsed_ms=\d+ tsc=ok/)
    })

    // The review can skip before attaching a remote job's worktree. The check still runs on its committed tip.
    for (const [name, body, enqueued] of [
      [
        'a failing touched test blocks the enqueue',
        "test('bug', () => { throw new Error('remote-bug') })",
        false,
      ],
      ['a passing touched test enqueues once', "test('ok', () => {})", true],
    ] as const) {
      test(`remote job, kernel review SKIP, never-attached worktree: ${name}`, async t => {
        const s = realFixture(t, body)
        const wt = join(tmp(t, 'kovo-ov-remote-wt-'), 'never-attached')
        const h = await jobDone(t, s, {
          real: true,
          remote: { localWorktree: wt },
          review: () => ({ ok: true, skipped: true }),
        })
        assert.equal(existsSync(wt), false)
        assert.doesNotMatch(h.log, /tsc-cold-cache/)
        assert.equal(h.merges, enqueued ? 1 : 0, h.log)
        if (enqueued) {
          assert.equal(h.result.exit, 0, h.log)
          assert.match(h.log, /PRE_ENQUEUE_CHECK job=feat ok=1 selected=1 elapsed_ms=\d+ tsc=ok/)
        } else {
          assert.equal(h.result.exit, 1)
          assert.equal(h.result.detail, 'merge-failed')
          assert.match(h.log, /PRE_ENQUEUE_FAIL job=feat reason=fast-test/)
          assert.match(h.result.merge.summary, /remote-bug/)
        }
      })
    }

    test('a cold typecheck still runs impacted tests in the scratch merge', async t => {
      const s = realFixture(t, "test('bug', () => { throw new Error('cold-bug') })")
      rmSync(join(s.repo, '.kovo'), { recursive: true })
      const h = await jobDone(t, s, { real: true, review: () => ({ ok: true }) })
      assert.match(h.log, /PRE_ENQUEUE_FAIL job=feat reason=fast-test selected=1/)
      assert.match(h.result.merge.summary, /cold-bug/)
      assert.equal(h.merges, 0, h.log)
      assert.equal(h.result.detail, 'merge-failed')
    })

    test('the shared pre-enqueue check tests the pinned SHA after the branch advances', t => {
      const s = realFixture(t, "test('pinned', () => { throw new Error('pinned-head-bug') })")
      const before = s.git('rev-parse', 'HEAD')
      let after: string | undefined
      const run = ov.preEnqueueWithHeads(
        { stream: 'feat', branch: BRANCH, localWorktree: s.repo, postJobPool: 'local' },
        {
          repoRoot: s.repo,
          env: GIT_ENV,
          say: () => {},
          git: (cwd: string, args: string[], timeout?: number) => {
            const result = rs.defaultGit(cwd, args, timeout)
            if (!after && args.at(-1) === `refs/heads/${BRANCH}^{commit}`) {
              writeFileSync(
                join(s.repo, 'tests/fixture.test.ts'),
                "import { test } from 'node:test'\ntest('fixed', () => {})\n",
              )
              s.git('add', 'tests/fixture.test.ts')
              after = s.commit('fix fixture after pin')
            }
            return result
          },
        },
      )
      assert.notEqual(after, before)
      assert.equal(run.headStart, before)
      assert.equal(run.headEnd, after)
      assert.equal(run.pre.ok, false)
      if (!run.pre.ok) assert.match(run.pre.detail, /pinned-head-bug/)
    })

    test('a bound pre-enqueue result without a touched-test verdict fails closed, never enqueues', async t => {
      const s = setup(t)
      const skipped: Pre = { ...PASS, skipped: 'no-branch' }
      const h = await jobDone(t, s, { review: () => ({ ok: true }), pre: () => skipped })
      assert.equal(h.merges, 0)
      assert.equal(h.result.exit, 1)
      assert.match(h.log, /KERNEL_REVIEW_OVERLAP_RERUN job=feat mode=pre-enqueue skipped=no-branch/)
      assert.match(h.log, /KERNEL_REVIEW_OVERLAP_NO_VERDICT job=feat skipped=no-branch/)
    })

    test('reviewer worktree edits never reach the concurrent check: it checks the committed head bytes', async t => {
      const marker = join(tmp(t, 'kovo-ov-marker-'), 'tsc-started')
      const failing = "test('committed', () => { throw new Error('committed-head-bug') })"
      const s = realFixture(t, failing, marker)
      const fixture = join(s.repo, 'tests/fixture.test.ts')
      const h = await jobDone(t, s, {
        real: true,
        // Once tsc starts in the scratch tree, the reviewer edits the branch worktree to mask the committed failure.
        review: () => {
          for (let i = 0; i < 200 && !existsSync(marker); i++) block(50)
          assert.ok(existsSync(marker), 'pre-enqueue tsc never started')
          writeFileSync(fixture, "import { test } from 'node:test'\ntest('masked', () => {})\n")
          block(1200)
          writeFileSync(fixture, `import { test } from 'node:test'\n${failing}\n`)
          return { ok: true }
        },
      })
      assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'merge-failed', 0], h.log)
      assert.match(h.log, /PRE_ENQUEUE_FAIL job=feat reason=fast-test/)
      const worktrees = s.git('worktree', 'list', '--porcelain').split('\n')
      assert.equal(worktrees.filter(l => l.startsWith('worktree ')).length, 1, 'snapshot removed')
    })
  })
})

describe('kovo-dispatch R3-05: the review chain attests only its own reviewer commits', () => {
  /** Real chain on a kernel-touching branch; the reviewer spawn runs `reviewerCommits` in the worktree. */
  function chain(t: TestContext, reviewerCommits: (s: Repo) => void) {
    const s = setup(t, {
      'scripts/kernel-manifest.json': JSON.stringify({ files: ['src/k.ts'] }),
      'src/k.ts': 'export const k = 1\n',
    })
    const env = { ...GIT_ENV, KOVO_GATE_STATE_DIR: tmp(t, 'kovo-ov-state-') }
    const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
      const line = [cmd, ...args].join(' ')
      if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env })
      if (line.includes('kernel-format-equivalence.ts'))
        return { status: 1, stdout: '', stderr: '' }
      if (line.includes('scripts/dispatch-worker.mjs')) reviewerCommits(s)
      return { status: 0, stdout: '', stderr: '' }
    }
    const say: string[] = []
    const job = {
      stream: 'feat',
      branch: BRANCH,
      localWorktree: s.repo,
      baseSha: s.base,
      postJobPool: 'local',
      autoMerge: true,
      kernelLane: true,
    }
    const r = krv.runKernelReviewChain(job, {
      repoRoot: s.repo,
      env,
      say: (l: string) => say.push(l),
      spawnSync: spawn,
      exists: () => true,
    })
    return { r, s, log: say.join('\n') }
  }
  const TRAILERS = 'Reviewed-by: claude-opus-5-5 fp-case\nAuthor-model: claude-opus-5-5'

  test("the reviewer's trailer-bearing descendant commits -> pass with that head", t => {
    let own = ''
    const c = chain(t, s => {
      s.commit(`review: fix\n\n${TRAILERS}`)
      own = s.commit(`review: pin fp case\n\n${TRAILERS}`)
    })
    assert.equal(c.r.ok, true, c.log)
    assert.equal(c.r.head, own)
  })

  const CO_AUTHOR = 'Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'
  const MOVED = /KERNEL_REVIEW_FAILED job=feat branch moved during the review: commit\(s\) without/

  test('Author-model followed by a separate Co-Authored-By paragraph still attests -> pass', t => {
    let own = ''
    const c = chain(t, s => {
      own = s.commit(`review: pin fp case\n\n${TRAILERS}\n\n${CO_AUTHOR}`)
    })
    assert.equal(c.r.ok, true, c.log)
    assert.equal(c.r.head, own)
  })

  for (const [name, msg] of [
    [
      'no Author-model (only a Co-Authored-By paragraph)',
      `review: x\n\nReviewed-by: claude-opus-5-5 fp\n\n${CO_AUTHOR}`,
    ],
    ['a different Author-model', `review: x\n\nAuthor-model: claude-sonnet-5-5\n\n${CO_AUTHOR}`],
    [
      'a conflicting second Author-model',
      `review: x\n\n${TRAILERS}\n\nAuthor-model: gpt-x\n${CO_AUTHOR}`,
    ],
    ['Author-model only in body prose', 'review: x\n\nWe set Author-model: claude-opus-5-5 later.'],
    ['Author-model only as the subject', 'Author-model: claude-opus-5-5'],
  ] as const) {
    test(`a reviewer-session commit with ${name} fails the chain closed`, t => {
      const c = chain(t, s => {
        s.commit(msg)
      })
      assert.deepEqual([c.r.ok, c.r.detail], [false, 'kernel-review-failed'], c.log)
      assert.match(c.log, MOVED)
    })
  }

  test('a foreign commit landing during the reviewer session fails the chain closed', t => {
    const c = chain(t, s => {
      s.commit('foreign: lands mid-review')
      s.commit(`review: pin fp case\n\n${TRAILERS}`)
    })
    assert.deepEqual([c.r.ok, c.r.detail], [false, 'kernel-review-failed'])
    assert.match(
      c.log,
      /KERNEL_REVIEW_FAILED job=feat branch moved during the review: commit\(s\) without/,
    )
  })

  test('a rewritten (non-descendant) head during the reviewer session fails the chain closed', t => {
    const c = chain(t, s => {
      s.git('checkout', '-q', '--detach', s.base)
      const sibling = s.commit(`review: rewritten\n\n${TRAILERS}`)
      s.git('checkout', '-q', '-B', BRANCH, sibling)
    })
    assert.deepEqual([c.r.ok, c.r.detail], [false, 'kernel-review-failed'])
    assert.match(c.log, /branch moved during the review: head \w+ -> \w+ is not a descendant/)
  })
})
