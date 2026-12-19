/**
 * Landing vs the R3-05-attested head: when the preflight self-repair commits a kernel edit past the head the
 * kernel lane passed on, the pre-merge chain must re-run the R3-05 lane on the moved head (or fail closed) and
 * job-done must hand the landing exactly the head every lane ran on (`attestedHead`), on BOTH landing paths:
 * the --target-branch fast-merge (autoMerge=false) and the main merge train (autoMerge + R3-05 overlap).
 * Before the fix the chain returned `{ ok: true, head: null }` and the target row stayed exit=0 with no re-review.
 * Hermetic: temp git repo + worktree; real job-done / kernel guard / pre-merge chain / preflight review chain,
 * with the R3-05 reviewer and the gate / review / repair runners injected.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const pr = await load('scripts/lib/kovo-dispatch-preflight-review.mjs')
const kg = await load('scripts/lib/kovo-dispatch-kernel-guard.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const helpers = await load('scripts/lib/kovo-dispatch-helpers.mjs')

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'tl-test',
  GIT_AUTHOR_EMAIL: 'tl@test.local',
  GIT_COMMITTER_NAME: 'tl-test',
  GIT_COMMITTER_EMAIL: 'tl@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  KOVO_PRE_ENQUEUE_STATIC_CHECKS: '0',
}
const KERNEL_FILE = 'src/server/kernel/index.ts'
const TARGET = 'int/x'
type Review = { verdict: string; findings: unknown[] }
const PASS: Review = { verdict: 'PASS', findings: [] }
const P0: Review = {
  verdict: 'FAIL',
  findings: [
    {
      ruleId: 'R6',
      severity: 'P0',
      file: KERNEL_FILE,
      line: 1,
      proof: 'R6 seam defect',
      overridden: false,
    },
  ],
}
const PRE_PASS = {
  ok: true,
  tsc: 'ok',
  elapsedMs: 1,
  selected: 0,
  deferredBuild: 0,
  selection: 'scoped',
}
/** The R3-05 lane on its n-th run: pass, reject, or pass after adding its own Reviewed-by commit. */
type KernelRun = 'pass' | 'reject' | 'pass-with-commit'
type Lane = 'target' | 'merge-train'

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main + int/x + agents/<stream> (one kernel commit ahead) in its own worktree; a target-landing job ctx. */
function setup(t: TestContext, lane: Lane = 'target') {
  const repo = tmp(t, 'kovo-tl-repo-')
  const state = tmp(t, 'kovo-tl-state-')
  const wt = join(tmp(t, 'kovo-tl-wt-'), 'kern')
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (cwd: string, file: string, body: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), body)
    git(cwd, 'add', '-A')
    git(cwd, 'commit', '-q', '-m', `touch ${file}`)
    return git(cwd, 'rev-parse', 'HEAD')
  }
  git(repo, 'init', '-q', '-b', 'main')
  commit(repo, 'scripts/worker-gate.sh', '#!/usr/bin/env bash\nexit 0\n')
  commit(repo, 'scripts/kernel-manifest.json', JSON.stringify({ files: [KERNEL_FILE] }))
  commit(repo, KERNEL_FILE, 'export const verdict = 0\n')
  const base = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'branch', TARGET, 'main')
  const branch = 'agents/kern'
  git(repo, 'worktree', 'add', '-q', '-b', branch, wt, TARGET)
  const reviewedHead = commit(wt, KERNEL_FILE, 'export const verdict = 1\n')
  // Exactly the ctx kovo-dispatch writes for a --kernel-review --preflight-review implement job: onto the
  // integration branch (--target-branch: never auto-merges) or into the main merge train (auto-merge, deferred).
  const toTarget = lane === 'target'
  const planJob = {
    mode: 'implement',
    kernelReview: true,
    ...(toTarget ? { targetMerge: { into: TARGET } } : {}),
  }
  const premerge = pr.premergePlan({
    preflightReview: true,
    ...(toTarget ? { targetBranch: TARGET } : {}),
  })
  const job = {
    stream: 'kern',
    mode: 'implement',
    branch,
    baseSha: base,
    localWorktree: wt,
    out: null,
    autoMerge: !toTarget, // kovo-dispatch: autoMerge: !target && autoMerge
    deferMerge: !toTarget,
    landsOnTarget: toTarget,
    ...kg.kernelGuardJobCtx(planJob, pr.premergeJobCtx(planJob, premerge)),
  }
  const env = {
    ...GIT_ENV,
    KOVO_GATE_STATE_DIR: state,
    JOB_NAME: 'kern',
    JOB_EXIT: '0',
    KOVO_POOL_OFF: '1',
  }
  return { repo, state, wt, git, commit, branch, job, env, reviewedHead }
}

/** Real job-done -> kernel guard -> runPreMergeChain; the R3-05 lane is scripted per run (`kernelRuns`). */
async function jobDone(
  s: ReturnType<typeof setup>,
  reviews: Review[],
  kernelRuns: KernelRun[] = ['pass'],
) {
  const calls = {
    kernelHeads: [] as string[],
    review: 0,
    repair: 0,
    chain: null as null | { kind: string; ok: boolean; head?: unknown },
  }
  const runners = {
    runGate: () => ({ ok: true, tail: '' }),
    runReview: () => reviews[Math.min(calls.review++, reviews.length - 1)],
    runRepair: () => {
      calls.repair += 1
      s.commit(s.wt, KERNEL_FILE, 'export const verdict = 2 // post-review kernel delta\n')
      return { ok: true, exit: 0 }
    },
  }
  const kernel = () => {
    const run = kernelRuns[Math.min(calls.kernelHeads.length, kernelRuns.length - 1)]
    calls.kernelHeads.push(s.git(s.repo, 'rev-parse', s.branch))
    if (run === 'reject')
      return { ok: false, detail: 'kernel-review-failed', reason: 'R3-05 rejected' }
    if (run === 'pass-with-commit')
      s.commit(s.wt, 'tests/kernel-pin.test.ts', `// pin ${calls.kernelHeads.length}\n`)
    return { ok: true, kernelFiles: [KERNEL_FILE] }
  }
  const runKernelReview = (job: unknown, gateDeps: Record<string, unknown>) =>
    kg.runKernelGuardedPreMerge(job, gateDeps, (j: unknown, d: Record<string, unknown>) => {
      calls.chain = pr.runPreMergeChain(j, { ...d, ...runners }, { kernel })
      return pr.preMergeSeamResult(calls.chain)
    })
  const resultsDir = join(s.state, 'results')
  mkdirSync(resultsDir, { recursive: true })
  const ctxFile = join(s.state, 'ctx.json')
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: s.repo, resultsDir, jobs: { kern: s.job } }))
  const err: string[] = []
  const headOf = (d: { git: (c: string, a: string[]) => { stdout: string } }, r: string) =>
    d.git(r, ['rev-parse', `refs/heads/${s.branch}`]).stdout.trim()
  const code = await results.runJobDone(['--ctx', ctxFile], {
    env: s.env,
    stderr: { write: (l: string) => err.push(l) },
    runKernelReview,
    // Merge-train lane only (auto-merge + R3-05 overlap): hermetic oxfmt / pre-review guard / pre-enqueue check.
    preGateOxfmt: () => {},
    preReviewGuard: () => null,
    git: results.defaultGit,
    startPreEnqueue: async (_job: unknown, d: { git: never; repoRoot: string }) => {
      const headStart = headOf(d, d.repoRoot)
      return {
        pre: PRE_PASS,
        headStart,
        headEnd: headOf(d, d.repoRoot),
        startedAt: 0,
        finishedAt: 1,
      }
    },
  })
  assert.equal(code, 0)
  const row = JSON.parse(readFileSync(join(resultsDir, 'kern.json'), 'utf8'))
  return { row, calls, log: err.join(''), tip: s.git(s.repo, 'rev-parse', s.branch) }
}

for (const lane of ['target', 'merge-train'] as const) {
  describe(`${lane} landing keeps the R3-05-attested head`, () => {
    test('job ctx is the kernel lane + preflight review', t => {
      const s = setup(t, lane)
      assert.equal(s.job.kernelLane, true)
      assert.equal(s.job.preflightReview, true)
      assert.equal(s.job.reviewBase, lane === 'target' ? TARGET : 'main')
      assert.equal(s.job.autoMerge, lane !== 'target')
    })

    test('clean twin: preflight passes on the kernel-reviewed head -> green, attested at that head', async t => {
      const s = setup(t, lane)
      const { row, calls, log, tip } = await jobDone(s, [PASS])
      assert.equal(calls.repair, 0)
      assert.deepEqual(calls.kernelHeads, [s.reviewedHead])
      assert.deepEqual(
        { kind: calls.chain?.kind, head: calls.chain?.head },
        { kind: 'ok', head: s.reviewedHead },
      )
      assert.equal(tip, s.reviewedHead)
      assert.equal(row.exit, 0, log)
      assert.equal(row.attestedHead, s.reviewedHead)
      assert.equal(row.mergePending, lane === 'merge-train' ? true : undefined)
    })

    test('self-repair commits a kernel edit past the reviewed head -> R3-05 re-runs on it before landing', async t => {
      const s = setup(t, lane)
      const { row, calls, log, tip } = await jobDone(s, [P0, PASS])
      assert.equal(calls.repair, 1)
      assert.notEqual(tip, s.reviewedHead, 'the repair moved the branch past the R3-05 head')
      const delta = s.git(s.repo, 'diff', '--name-only', `${s.reviewedHead}..${tip}`)
      assert.equal(delta, KERNEL_FILE, 'the post-review delta is a kernel-manifest file')
      // The kernel lane ran on the reviewed head AND on the moved head: no unreviewed kernel delta lands.
      assert.deepEqual(calls.kernelHeads.slice(0, 2), [s.reviewedHead, tip])
      assert.match(log, /PREMERGE_KERNEL_REREVIEW job=kern/)
      assert.deepEqual(
        { kind: calls.chain?.kind, head: calls.chain?.head },
        { kind: 'ok', head: tip },
      )
      assert.equal(row.exit, 0, log)
      assert.equal(row.attestedHead, tip)
      assert.equal(row.mergePending, lane === 'merge-train' ? true : undefined)
    })

    test('the R3-05 re-review of the post-review kernel delta rejects -> the row fails closed', async t => {
      const s = setup(t, lane)
      const { row, calls, log } = await jobDone(s, [P0, PASS], ['pass', 'reject'])
      assert.equal(calls.kernelHeads.length, 2)
      assert.equal(calls.chain?.kind, 'failed')
      assert.notEqual(row.exit, 0, `unreviewed kernel head left job-done green:\n${log}`)
      assert.equal(row.attestedHead, undefined)
      assert.equal(row.mergePending, undefined)
    })

    test('the re-review moves the head again (its own commit, never preflighted) -> needs-review, fail closed', async t => {
      const s = setup(t, lane)
      const { row, calls, log } = await jobDone(s, [P0, PASS], ['pass', 'pass-with-commit'])
      assert.equal(calls.chain?.kind, 'needs-review')
      assert.match(log, /PREMERGE_HEAD_UNATTESTED job=kern/)
      assert.equal(row.exit, 1, log)
      assert.equal(row.detail, pr.PREMERGE_HEAD_UNATTESTED)
      assert.equal(row.attestedHead, undefined)
    })
  })
}

describe('fastMergeOntoTarget merges exactly the attested head', () => {
  test('a branch tip past the attested head never lands (head-moved); the attested tip fast-forwards', t => {
    const s = setup(t)
    const git = results.defaultGit
    const merge = (head: string) =>
      helpers.fastMergeOntoTarget({ repoRoot: s.repo, target: TARGET, branch: s.branch, head, git })
    const before = s.git(s.repo, 'rev-parse', TARGET)
    const moved = s.commit(s.wt, KERNEL_FILE, 'export const verdict = 3 // after the attestation\n')
    const refused = merge(s.reviewedHead)
    assert.equal(refused.exit, 1)
    assert.equal(refused.status, 'head-moved')
    assert.equal(s.git(s.repo, 'rev-parse', TARGET), before, 'the integration branch never moved')
    const landed = merge(moved)
    assert.equal(landed.status, 'fast-forward')
    assert.equal(s.git(s.repo, 'rev-parse', TARGET), moved)
  })
})
