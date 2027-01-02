/**
 * Shared hermetic harness for the R3-05 kovo-dispatch overlap suites (`tests/kovo-dispatch-kernel-review-overlap*.test.ts`):
 * a temp git repo with `main` + `agents/feat`, and the real job-done hook (`runJobDone`) with scripted review and
 * pre-enqueue checks. Each suite file that imports it opts into the impacted-suite runner path below.
 */
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { PreEnqueueResult as Pre } from '../../scripts/lib/pre-enqueue-check.mts'
import { hermeticHostEnv } from './hermetic-host-env.ts'
// These cases pin the opt-in impacted-suite runner path (the check is static-only by default).
process.env.KOVO_PRE_ENQUEUE_RUN_TESTS = '1'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
export const rs = await load('scripts/lib/kovo-dispatch-results.mjs')
export const ov = await load('scripts/lib/kovo-dispatch-kernel-overlap.mts')
export const krv = await load('scripts/lib/kovo-dispatch-kernel-review.mjs')

export const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'ov-test',
  GIT_AUTHOR_EMAIL: 'ov@test.local',
  GIT_COMMITTER_NAME: 'ov-test',
  GIT_COMMITTER_EMAIL: 'ov@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  // realFixture's `scripts/` symlinks this checkout: its static ratchets would run over this checkout (the
  // symlinked runner never reaches main, so they report no result). They have their own fixture
  // (tests/pre-enqueue-static-ratchets.test.ts).
  KOVO_PRE_ENQUEUE_STATIC_CHECKS: '0',
}
export const BRANCH = 'agents/feat'

type Review = { ok: boolean; detail?: string; head?: string | null }
type GitResult = { code: number; stdout: string }
type PreDeps = { git: (cwd: string, a: string[]) => GitResult; repoRoot: string }

export const stats = { elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 'scoped' }
/** The passing variant (the type a same-module `const PASS: Pre` narrows to), so suites can spread and extend it. */
export const PASS: Extract<Pre, { ok: true }> = { ...stats, ok: true, tsc: 'ok' }
export const TSC_FAIL: Pre = {
  ...stats,
  ok: false,
  reason: 'tsc',
  detail: 'a.ts(1,1): error TS2322: nope',
  failedFiles: ['a.ts'],
  firstError: 'a.ts(1,1): error TS2322: nope',
}

export function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/**
 * The env every real check child of one case runs under: GIT_ENV's identity + pinned knobs on a case-owned host
 * sandbox (hermetic-host-env.ts). The nested fast-test runner then claims test slots from its own pool, never the
 * `~/.cache/kovo/test-slots` its parent gate runner holds, and the scratch merge never takes a live gate's
 * `gate-slot-<n>` worktree.
 */
export function caseEnv(t: TestContext, extra: Readonly<Record<string, string>> = {}) {
  const pinned: Record<string, string> = {
    GIT_AUTHOR_NAME: GIT_ENV.GIT_AUTHOR_NAME,
    GIT_AUTHOR_EMAIL: GIT_ENV.GIT_AUTHOR_EMAIL,
    GIT_COMMITTER_NAME: GIT_ENV.GIT_COMMITTER_NAME,
    GIT_COMMITTER_EMAIL: GIT_ENV.GIT_COMMITTER_EMAIL,
    GIT_CONFIG_GLOBAL: GIT_ENV.GIT_CONFIG_GLOBAL,
    KOVO_PRE_ENQUEUE_RUN_TESTS: '1',
    KOVO_PRE_ENQUEUE_STATIC_CHECKS: GIT_ENV.KOVO_PRE_ENQUEUE_STATIC_CHECKS,
  }
  return hermeticHostEnv(tmp(t, 'kovo-ov-host-'), { ...pinned, ...extra })
}

/** main + agents/feat (checked out, clean) one commit ahead; `files` land in the feat commit. */
export function setup(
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

export type Repo = ReturnType<typeof setup>

/**
 * Real job-done hook for one auto-merge review job. `review(n)` / `pre(n)` script the n-th call; events
 * record `<kind>:start:<n>` / `<kind>:end:<n>` plus `merge` (the deferred merge-train enqueue, `mergePending`).
 */
export async function jobDone(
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
  const jobLog = join(dir, 'job.log')
  writeFileSync(jobLog, '[kovo-dispatch] DONE status=clean exit=0 stream=feat\n')
  const events: string[] = []
  const err: string[] = []
  const preHeads: (string | null)[] = []
  let reviews = 0
  let pres = 0
  const check = async (job: { branch: string; localWorktree: string }, d: PreDeps) => {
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
  const startPreEnqueue = (job: { branch: string; localWorktree: string }, d: PreDeps) => ({
    done: check(job, d),
    cancel: async () => {},
  })
  const code = await rs.runJobDone(['--ctx', ctxFile], {
    env: caseEnv(t, {
      KOVO_STATE_DIR: dir,
      JOB_NAME: 'feat',
      JOB_EXIT: '0',
      JOB_LOG: jobLog,
      ...(opts.remote ? { JOB_NODE: 'w1' } : {}),
    }),
    stderr: { write: (l: string) => err.push(l) },
    preGateOxfmt: () => events.push('oxfmt'),
    startKernelReview: () => {
      const review = async () => {
        const n = ++reviews
        events.push(`review:start:${n}`)
        const r = await opts.review(n)
        events.push(`review:end:${n}`)
        return r
      }
      return { done: review(), cancel: async () => {} }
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

export const at = (events: string[], e: string) => {
  const i = events.indexOf(e)
  assert.ok(i >= 0, `${e} missing from ${events.join(',')}`)
  return i
}
export type { Pre }
