/**
 * scripts/merge-batch.mjs preflight: a per-branch R3-05 review that never produced a verdict (the checker child
 * timed out and was SIGKILLed -> merge-train-kernel-review `infra_fault`) is an infrastructure fault, not a review
 * violation. A kernel-lane branch must settle with a merge-train RETRY status (GATE_UNAVAILABLE, re-queued), exactly
 * like land()'s landing-tip review, never the terminal BLOCKED_KERNEL_REVIEW. Today preflight passes only `kr.note`
 * to `preflightReviewStatus`, which blames any kernel-lane branch regardless of `kr.kind`.
 *
 * Hermetic: real temp git repo, injected gate + landing checks; the preflight review runs the real
 * `defaultKernelReview` -> `trainKernelReview` child spawn against a scripted checker. Clean twin: a checker that
 * returns a real violation still blocks the branch with BLOCKED_KERNEL_REVIEW.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)
const { RETRY_STATUSES } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-status.mts')).href
)

const MANIFEST = 'scripts/kernel-manifest.json'
const LISTED = 'src/server/kernel/listed-oracle.ts'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'preflight-fault-test',
  GIT_AUTHOR_EMAIL: 'preflight-fault@test.local',
  GIT_COMMITTER_NAME: 'preflight-fault-test',
  GIT_COMMITTER_EMAIL: 'preflight-fault@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const HUNG_CHECKER = 'setInterval(() => {}, 1 << 30)\n'
const VIOLATION_CHECKER = `process.stdout.write(JSON.stringify({ ok: false, kernelFilesTouched: [${JSON.stringify(LISTED)}],
  formatEquivalentFiles: [], typeOnlyEquivalentFiles: [], deadExportDeletions: [],
  violations: ['kernel commit lacks Reviewed-by'] }) + '\\n')
process.exitCode = 1
`

type Env = { repo: string; stateDir: string; checker: string; git: (...a: string[]) => string }

function setup(t: TestContext, checkerBody: string): Env {
  const root = mkdtempSync(join(tmpdir(), 'kovo-preflight-fault-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  const checker = join(root, 'checker.mjs')
  mkdirSync(repo)
  mkdirSync(stateDir)
  writeFileSync(checker, checkerBody)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  git('init', '-q', '-b', 'main')
  put(MANIFEST, `${JSON.stringify({ version: 1, files: [LISTED] })}\n`)
  put(LISTED, 'export function evaluateListedOracle(): boolean {\n  return false\n}\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'k1', 'main')
  put(LISTED, 'export function evaluateListedOracle(): boolean {\n  return true\n}\n')
  git('commit', '-q', '-am', 'feat: kernel-lane change')
  git('checkout', '-q', 'main')
  return { repo, stateDir, checker, git }
}

/** The preflight (per-branch worktree) review runs the real child-spawning review path; landing reviews pass. */
async function runBatch(env: Env, t: TestContext) {
  const prev = process.env.KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS
  process.env.KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS = '400'
  t.after(() => {
    if (prev === undefined) delete process.env.KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS
    else process.env.KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS = prev
  })
  let preflightReviews = 0
  const kernelReview = (o: { worktree: string; base: string }) => {
    if (!o.worktree.includes('kovo-merge-batch-pre-')) return { ok: true, note: '' }
    preflightReviews += 1
    return mb.defaultKernelReview(o, env.checker)
  }
  const s = await mb.runMergeBatch(
    {
      repo: env.repo,
      base: 'main',
      remoteGate: 'off',
      stateDir: env.stateDir,
      branches: ['k1'],
      opusReview: false,
    },
    {
      gate: async () => ({ ok: true }),
      kernelReview,
      landingChecks: async () => ({ ok: true }),
      rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
      postMergeReview: () => ({ started: false, skipped: 'test' }),
      skipSync: true,
    },
  )
  assert.equal(preflightReviews, 1, 'the preflight review ran once for the kernel-lane branch')
  return s.results.find((r: { branch: string }) => r.branch === 'k1')
}

describe('merge-batch preflight R3-05 review: a checker fault on a kernel-lane branch is transient', () => {
  test('a timed-out (SIGKILLed) preflight checker re-queues the kernel-lane ticket instead of blocking it', async t => {
    const env = setup(t, HUNG_CHECKER)
    const startMain = env.git('rev-parse', 'main')
    const row = await runBatch(env, t)
    assert.match(
      row.note,
      /timed out after 400ms/,
      'the preflight review hit the checker wall clock',
    )
    assert.equal(env.git('rev-parse', 'main'), startMain, 'the unreviewed branch never lands')
    assert.ok(
      RETRY_STATUSES.includes(row.status),
      `preflight checker timeout must settle as a retry status (GATE_UNAVAILABLE), got ${row.status}: ${row.note}`,
    )
  })

  test('clean twin: a real preflight checker violation still blocks the kernel-lane ticket', async t => {
    const env = setup(t, VIOLATION_CHECKER)
    const startMain = env.git('rev-parse', 'main')
    const row = await runBatch(env, t)
    assert.equal(row.status, 'BLOCKED_KERNEL_REVIEW', row.note)
    assert.match(row.note, /kernel commit lacks Reviewed-by/)
    assert.equal(env.git('rev-parse', 'main'), startMain)
  })
})
