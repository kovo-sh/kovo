/**
 * TURN-KILLER-WAVE2: a — `$0` isolated flake recheck before AUTO_REPAIR. A `PRE_ENQUEUE_FAIL reason=fast-test`
 * on <= 3 test files the branch never touched is re-run once in isolation on the same main+tip merge; a clean
 * pass logs PRE_ENQUEUE_FLAKE_RECOVERED and enqueues, anything else keeps the merge-failed row (fail closed).
 * Pure-policy cases use stubs; the retry and the job-done wiring run real git + `node --test` in a temp repo.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { PreEnqueueResult as Pre } from '../scripts/lib/pre-enqueue-check.mts'
import {
  FLAKE_RECHECK_FILE_THRESHOLD,
  preEnqueueFlakeRecheck,
  recheckPreEnqueueFlake,
  rerunIsolatedOnMergedTree,
} from '../scripts/lib/kovo-dispatch-auto-merge.mts'
import type { FlakeRecheckVerdict } from '../scripts/lib/kovo-dispatch-auto-merge.mts'
import { branchHead, runKernelReviewOverlap } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'

// Untyped .mjs: loaded by URL like the sibling job-done suites.
const rsUrl = new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
const { defaultGit, runJobDone } = await import(rsUrl)

const stats = { elapsedMs: 1, selected: 1, deferredBuild: 0, selection: 'scoped' }
const fastFail = (failedFiles: string[]): Pre => ({
  ...stats,
  ok: false,
  reason: 'fast-test',
  detail: 'FAIL',
  failedFiles,
  firstError: 'FAIL',
})

function stubDeps(opts: { touched?: string[] | null; rerunOk?: boolean | 'throw' }) {
  const lines: string[] = []
  const reruns: (readonly string[])[] = []
  return {
    lines,
    reruns,
    deps: {
      touched: () => (opts.touched === undefined ? ['src/a.ts'] : opts.touched),
      rerun: (files: readonly string[]) => {
        reruns.push(files)
        if (opts.rerunOk === 'throw') throw new Error('worktree-add failed')
        return opts.rerunOk === false
          ? { kind: 'failed' as const, detail: 'not ok 1 - boom' }
          : { kind: 'passed' as const }
      },
      say: (l: string) => lines.push(l),
    },
  }
}

describe('preEnqueueFlakeRecheck policy', () => {
  test('(a) untouched fast-test files pass in isolation -> recovered (AUTO_REPAIR skipped)', () => {
    const s = stubDeps({})
    const v = preEnqueueFlakeRecheck(
      'feat',
      fastFail(['tests/x.test.ts', 'tests/y.test.ts']),
      s.deps,
    )
    assert.deepEqual(v, { kind: 'recovered', files: ['tests/x.test.ts', 'tests/y.test.ts'] })
    assert.deepEqual(s.reruns, [['tests/x.test.ts', 'tests/y.test.ts']])
    assert.match(
      s.lines.join('\n'),
      /PRE_ENQUEUE_FLAKE_RECOVERED job=feat files=tests\/x\.test\.ts,tests\/y/,
    )
  })

  test('(b) a failing test the branch touched is never retried', () => {
    const s = stubDeps({ touched: ['src/a.ts', 'tests/x.test.ts'] })
    const v = preEnqueueFlakeRecheck('feat', fastFail(['tests/x.test.ts']), s.deps)
    assert.equal(v.kind, 'ineligible')
    assert.equal(s.reruns.length, 0)
    assert.match(s.lines.join('\n'), /PRE_ENQUEUE_FLAKE_RECHECK job=feat skipped=touched-test/)
  })

  test('(b) unknown branch files fail closed (no retry)', () => {
    const s = stubDeps({ touched: null })
    assert.equal(
      preEnqueueFlakeRecheck('feat', fastFail(['tests/x.test.ts']), s.deps).kind,
      'ineligible',
    )
    assert.equal(s.reruns.length, 0)
  })

  test('(c) the isolated retry fails again (or cannot run) -> still-failing, AUTO_REPAIR keeps the row', () => {
    for (const rerunOk of [false, 'throw'] as const) {
      const s = stubDeps({ rerunOk })
      const v = preEnqueueFlakeRecheck('feat', fastFail(['tests/x.test.ts']), s.deps)
      assert.equal(v.kind, 'still-failing')
      assert.match(s.lines.join('\n'), /PRE_ENQUEUE_FLAKE_RECHECK job=feat result=still-failing/)
      assert.doesNotMatch(s.lines.join('\n'), /PRE_ENQUEUE_FLAKE_RECOVERED/)
    }
  })

  test('(d) tsc / conflict / trailer failures are never retried', () => {
    for (const reason of ['tsc', 'conflict', 'contract-change', 'node-runtime'] as const) {
      const s = stubDeps({})
      const pre = { ...fastFail(['tests/x.test.ts']), reason } as Pre
      assert.deepEqual(preEnqueueFlakeRecheck('feat', pre, s.deps), {
        kind: 'ineligible',
        why: 'not-fast-test',
      })
      assert.equal(s.reruns.length, 0)
    }
  })

  test('more than the threshold, zero, or non-test failed files are never retried', () => {
    const many = Array.from(
      { length: FLAKE_RECHECK_FILE_THRESHOLD + 1 },
      (_, i) => `tests/f${i}.test.ts`,
    )
    for (const files of [many, [], ['src/a.ts']]) {
      const s = stubDeps({})
      assert.equal(preEnqueueFlakeRecheck('feat', fastFail(files), s.deps).kind, 'ineligible')
      assert.equal(s.reruns.length, 0)
    }
  })
})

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

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main holds `tests/main.test.mjs` (`mainTest` body); agents/feat touches `src/a.mjs` (+ `branchFiles`). */
function setup(t: TestContext, mainTest: string, branchFiles: Record<string, string> = {}) {
  const repo = tmp(t, 'kovo-flake-repo-')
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
  for (const [rel, body] of Object.entries(branchFiles)) write(rel, body)
  git('add', '-A')
  git('commit', '-q', '-m', 'feat')
  return { repo, base }
}

const scratchEnv = (t: TestContext) => ({ ...GIT_ENV, KOVO_TMPDIR: tmp(t, 'kovo-flake-scratch-') })

describe('real merged-tree isolated retry', () => {
  test('an untouched passing test recovers; a deterministic failure stays failing', t => {
    for (const [body, ok] of [
      [PASSING, true],
      [FAILING, false],
    ] as const) {
      const s = setup(t, body)
      const r = rerunIsolatedOnMergedTree(
        { repoRoot: s.repo, branch: BRANCH, env: scratchEnv(t), git: defaultGit },
        ['tests/main.test.mjs'],
      )
      assert.equal(r.kind, ok ? 'passed' : 'failed', JSON.stringify(r))
      const lines: string[] = []
      const job = { stream: 'feat', branch: BRANCH, baseSha: s.base }
      const deps = {
        repoRoot: s.repo,
        git: defaultGit,
        env: scratchEnv(t),
        say: (l: string) => lines.push(l),
      }
      const v = recheckPreEnqueueFlake(job, fastFail(['tests/main.test.mjs']), deps)
      assert.equal(v.kind, ok ? 'recovered' : 'still-failing', lines.join('\n'))
      if (!ok) assert.match(lines.join('\n'), /still-failing files=tests\/main\.test\.mjs/)
    }
  })

  test('a test file the branch touched is never retried, even when it would pass', t => {
    const s = setup(t, PASSING, { 'tests/main.test.mjs': PASSING.replace('ok', 'ok2') })
    const lines: string[] = []
    const job = { stream: 'feat', branch: BRANCH, baseSha: s.base }
    const deps = {
      repoRoot: s.repo,
      git: defaultGit,
      env: scratchEnv(t),
      say: (l: string) => lines.push(l),
    }
    const v = recheckPreEnqueueFlake(job, fastFail(['tests/main.test.mjs']), deps)
    assert.equal(v.kind, 'ineligible')
    assert.match(lines.join('\n'), /skipped=touched-test files=tests\/main\.test\.mjs/)
  })
})

/** Real job-done hook (kernel-lane auto-merge job) whose pre-enqueue check reports `pre`. */
async function jobDone(
  t: TestContext,
  s: { repo: string; base: string },
  pre: Pre,
  recheck?: (job: unknown, pre: Pre) => FlakeRecheckVerdict,
) {
  const dir = tmp(t, 'kovo-flake-ctx-')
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
    kernelReviewMode: 'sync', // the synchronous reviewer overlap (--sync-kernel-review)
    allowKernel: true,
  }
  const ctxFile = join(dir, 'ctx.json')
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: s.repo, resultsDir, jobs: { feat: job } }))
  const err: string[] = []
  const head = () => branchHead(defaultGit, s.repo, BRANCH)
  const code = await runJobDone(['--ctx', ctxFile], {
    env: { ...scratchEnv(t), KOVO_STATE_DIR: dir, JOB_NAME: 'feat', JOB_EXIT: '0' },
    stderr: { write: (l: string) => err.push(l) },
    preGateOxfmt: () => {},
    runKernelReview: async () => ({ ok: true }),
    git: defaultGit,
    ...(recheck ? { recheckPreEnqueueFlake: recheck } : {}),
    startPreEnqueue: async () => {
      const at = Date.now()
      return { pre, headStart: head(), headEnd: head(), startedAt: at, finishedAt: at }
    },
  })
  assert.equal(code, 0)
  const file = join(resultsDir, 'feat.json')
  return {
    result: existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null,
    log: err.join(''),
  }
}

describe('job-done wiring', () => {
  test('a recovered flake enqueues (mergePending) without a merge-failed row', async t => {
    const s = setup(t, PASSING)
    const h = await jobDone(t, s, fastFail(['tests/main.test.mjs']))
    assert.match(h.log, /PRE_ENQUEUE_FLAKE_RECOVERED job=feat files=tests\/main\.test\.mjs/)
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.result.mergePending, true, h.log)
  })

  test('a genuine regression keeps the merge-failed row for AUTO_REPAIR', async t => {
    const s = setup(t, FAILING)
    const h = await jobDone(t, s, fastFail(['tests/main.test.mjs']))
    assert.doesNotMatch(h.log, /PRE_ENQUEUE_FLAKE_RECOVERED/)
    assert.deepEqual(
      [h.result.exit, h.result.detail, h.result.merge.preEnqueueReason],
      [1, 'merge-failed', 'fast-test'],
    )
  })
})

/**
 * pmr-12df20b2aa06 / pmr-b8fb6f1d1ba4: a `capacity-timeout` recheck (the isolated retry never ran) never ledgers a
 * pass, so the head's first-try fast-test FAIL row stands and the train refuses a same-head enqueue
 * (preEnqueueStanding -> DROPPED, never repaired). Even a pure timeout tail must fail closed to a repairable
 * merge-failed row, in job-done's failPre and in the R3-05 overlap's pre-review outcome.
 */
describe('capacity-timeout recheck fails closed to a repairable merge-failed row', () => {
  const SLOW = 'tests/main.test.mjs'
  const timeoutTail = [
    `GATE_FILE_VERDICT {"file":"${SLOW}","verdict":"timeout"}`,
    'Failing test files (unlisted failures):',
    `  FAIL ${SLOW} (1 unlisted / 1 cases, 55000ms) — TIMEOUT (>55s)`,
    `    - [unlisted] <timeout> (${SLOW})`,
    '      TIMEOUT (>55s)',
  ].join('\n')
  const timeoutPre = {
    ...stats,
    ok: false as const,
    reason: 'fast-test' as const,
    detail: timeoutTail,
    failedFiles: [SLOW],
    firstError: 'FAIL',
  }
  // `touched: []` (untouched by the branch) is the shape the reverted defer read: pre-fix it deferred this verdict.
  const capacity = (failed: Pre) =>
    ({
      kind: 'capacity-timeout',
      files: failed.ok ? [] : failed.failedFiles,
      detail: 'pick: pool_saturated',
      touched: [],
    }) as FlakeRecheckVerdict

  test('job-done: a pure timeout flake with no recheck capacity is merge-failed, never mergePending', async t => {
    const s = setup(t, PASSING)
    const h = await jobDone(t, s, timeoutPre, (_job, pre) => capacity(pre))
    assert.doesNotMatch(h.log, /PRE_ENQUEUE_FLAKE_DEFERRED/)
    assert.notEqual(h.result.mergePending, true, h.log)
    assert.deepEqual(
      [h.result.exit, h.result.detail, h.result.merge.preEnqueueReason],
      [1, 'merge-failed', 'fast-test'],
      h.log,
    )
  })

  test('R3-05 overlap: an agreed pure timeout failure with no recheck capacity aborts before the review', async () => {
    const HEAD = 'a'.repeat(40)
    let reviews = 0
    const lines: string[] = []
    const out = await runKernelReviewOverlap(
      { stream: 'kern', branch: 'agents/kern' },
      {
        runReview: () => {
          reviews += 1
          return { ok: true }
        },
        startPreEnqueue: async () => ({
          pre: timeoutPre,
          headStart: HEAD,
          headEnd: HEAD,
          startedAt: 0,
          finishedAt: 1,
        }),
        preReviewGuard: () => timeoutPre,
        recheckFlake: failure => capacity(failure),
        reviewFailureDetail: 'kernel-review-failed',
        git: () => ({ code: 0, stdout: HEAD, stderr: '' }),
        repoRoot: '/unused',
        say: l => lines.push(l),
      },
    )
    assert.equal(reviews, 0, lines.join('\n'))
    assert.deepEqual(out.preReview, { kind: 'failed', failure: timeoutPre })
  })
})
