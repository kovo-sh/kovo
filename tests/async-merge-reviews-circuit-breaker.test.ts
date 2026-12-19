/**
 * ASYNC-ALL-MERGE-REVIEWS a: first-error reviewer auth-outage detection (post-merge-review-health.json +
 * one REVIEWER_AUTH_OUTAGE alert), the single-probe dispatch during an outage + the recovery drain, and the
 * idempotent p0 fix-forward coord-backlog filing. Real git, the real
 * check-kernel-review.ts, real `post-land-orchestrator.mts` + redblue loop processes; only the reviewer session is a
 * stand-in (`KOVO_REDBLUE_DISPATCH_BIN`).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runPostMergeKernelLane } from '../scripts/lib/kernel-async-post-review.mts'
import { doneItems, mutateBacklog, readBacklog } from '../scripts/lib/coord-backlog.mts'
import {
  fileP0FixForward,
  isReviewerAuthFailure,
  readReviewerHealth,
  recordReviewerAuthOutage,
  recordReviewerHealthy,
  reviewerHealthPath,
} from '../scripts/lib/post-merge-review-health.mts'
import { runPostMergeReview } from '../scripts/lib/post-merge-review.mts'
import { withKernelReviewerHost } from './helpers/review-host-unit.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const FUZZ_TEST = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
/** Per real-process child; a hang guard, not a latency budget. */
const CHILD_HANG_GUARD_MS = 30_000
const CHECK_WRAPPER = `import { spawnSync } from 'node:child_process'
const argv = [${JSON.stringify(CHECKER)}, ...process.argv.slice(2), '--root', process.cwd()]
process.exitCode = spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1
`
const REJECTING_REVIEWER = `import { writeFileSync } from 'node:fs'
writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'REJECTED', findings: [
  { file: ${JSON.stringify(IMPL)}, line: 2, invariant: 'the clean twin stays unconfirmed', summary: 'boundary admitted' },
] }))
console.log('[dispatch-worker] DONE status=clean exit=0')
`
const LOGIN_PROMPT = 'Not logged in · Please run /login'
const tmp = (t: TestContext, prefix: string) => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function sandbox(t: TestContext) {
  const root = tmp(t, 'kovo-async-reviews-')
  const [repo, state, home] = ['repo', 'state', 'home'].map(d => join(root, d))
  for (const d of [state, home]) mkdirSync(d, { recursive: true })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'r305',
    GIT_AUTHOR_EMAIL: 'r305@test.local',
    GIT_COMMITTER_NAME: 'r305',
    GIT_COMMITTER_EMAIL: 'r305@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: home,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_R305_POOL_SCHEDULER_BIN: join(REPO_ROOT, 'tests/helpers/fake-pool-scheduler.mts'),
  }
  for (const k of [
    'GIT_DIR',
    'GIT_WORK_TREE',
    'GIT_INDEX_FILE',
    'NODE_TEST_CONTEXT',
    'KOVO_COMPUTE_POOL',
    'CI',
  ])
    delete env[k]
  Object.assign(env, withKernelReviewerHost(t, env)) // consumer unit PATH + a resolvable reviewer CLI
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (cwd: string, file: string, body: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), body)
  }
  const fn = (op: string) => `export function alpha(n: number): boolean {\n  return n ${op} 0\n}\n`
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  write(repo, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [IMPL] }))
  write(repo, 'scripts/check-kernel-review.ts', CHECK_WRAPPER)
  write(repo, FUZZ_TEST, "import { test } from 'node:test'\ntest('fp fuzz stand-in', () => {})\n")
  write(repo, IMPL, fn('>'))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  /** A kernel branch off main, run through the async lane, optionally landed --no-ff. */
  const kernelBranch = (stream: string, op: string) => {
    const wt = join(root, 'wt', stream)
    const branch = `agents/${stream}`
    git(repo, 'worktree', 'add', '-q', '-b', branch, wt, 'main')
    write(wt, IMPL, fn(op))
    git(wt, 'add', '-A')
    git(wt, 'commit', '-q', '-m', `feat: kernel boundary ${op}`)
    const job = { stream, branch, localWorktree: wt, baseSha: git(repo, 'rev-parse', 'main') }
    const lines: string[] = []
    const r = runPostMergeKernelLane(job, {
      repoRoot: repo,
      env,
      say: l => void lines.push(l),
    })
    const land = () =>
      git(repo, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    return { r, log: lines.join('\n'), wt, land }
  }
  return { root, repo, state, env, git, kernelBranch }
}

describe('first-error reviewer auth-outage detection', () => {
  test('the first auth failure writes the health file + ONE alert; recovery flips it back', t => {
    const state = tmp(t, 'kovo-health-')
    assert.equal(readReviewerHealth(state, 'model').status, 'ok', 'missing file = healthy')
    assert.ok(isReviewerAuthFailure({ exit: 1, text: `claude: ${LOGIN_PROMPT}` }))
    assert.ok(isReviewerAuthFailure({ exit: 77, text: '' }))
    assert.ok(!isReviewerAuthFailure({ exit: 1, text: 'redblue status=no_verdict' }))
    const lines: string[] = []
    const say = (l: string) => void lines.push(l)
    const now = '2026-12-16T00:00:00.000Z'
    assert.equal(
      recordReviewerAuthOutage(
        state,
        { kind: 'model', reviewId: 'kernel-a', error: LOGIN_PROMPT, now },
        say,
      ),
      'opened',
    )
    for (let i = 0; i < 29; i++)
      assert.equal(
        recordReviewerAuthOutage(
          state,
          { kind: 'model', reviewId: `kernel-${i}`, error: LOGIN_PROMPT, now },
          say,
        ),
        'continued',
      )
    assert.equal(
      lines.filter(l => l.startsWith('REVIEWER_AUTH_OUTAGE ')).length,
      1,
      lines.join('\n'),
    )
    const doc = JSON.parse(readFileSync(reviewerHealthPath(state, 'model'), 'utf8'))
    assert.deepEqual(
      [doc.status, doc.error, doc.since, doc.failures, doc.reviewId],
      ['auth_outage', LOGIN_PROMPT, now, 30, 'kernel-a'],
    )
    assert.match(
      readFileSync(join(state, 'merge-logs', 'post-merge-p0.log'), 'utf8'),
      /REVIEWER_AUTH_OUTAGE review=kernel-a/,
    )
    assert.equal(
      recordReviewerHealthy(state, { kind: 'model', reviewId: 'kernel-b', now }, say),
      'recovered',
    )
    assert.equal(
      recordReviewerHealthy(state, { kind: 'model', reviewId: 'kernel-c', now }, say),
      'healthy',
    )
    assert.equal(readReviewerHealth(state, 'model').status, 'ok')
    assert.equal(lines.filter(l => l.startsWith('REVIEWER_AUTH_RECOVERED ')).length, 1)
    writeFileSync(reviewerHealthPath(state, 'model'), '{not json')
    assert.equal(
      readReviewerHealth(state, 'model').status,
      'auth_outage',
      'unreadable health fails closed',
    )
  })

  test('the general post-merge review child opens the outage on auth_missing and closes it on a verdict', async t => {
    const state = tmp(t, 'kovo-health-pmr-')
    const range = {
      repo: state,
      baseSha: 'a'.repeat(40),
      headSha: 'b'.repeat(40),
      branches: [],
      stateDir: state,
      queueFile: join(state, 'q.json'),
    }
    const lines: string[] = []
    const say = (l: string) => void lines.push(l)
    const denied = async () => ({
      verdict: 'DEGRADED_ASYNC',
      reason: LOGIN_PROMPT,
      authMissing: true,
    })
    await runPostMergeReview(range, { review: denied, say })
    assert.equal(readReviewerHealth(state, 'rule').status, 'auth_outage', lines.join('\n'))
    assert.ok(
      lines.some(l => l.startsWith('REVIEWER_AUTH_OUTAGE ')),
      lines.join('\n'),
    )
    await runPostMergeReview(
      { ...range, headSha: 'c'.repeat(40) },
      { review: async () => ({ verdict: 'PASS', findings: [] }), say },
    )
    assert.equal(readReviewerHealth(state, 'rule').status, 'ok')
    assert.ok(
      lines.some(l => l.startsWith('REVIEWER_AUTH_RECOVERED ')),
      lines.join('\n'),
    )
  })
})

describe('reviewer auth-outage single probe', () => {
  test('an auth outage sends one probe review; its verdict recovers health and drains the rest', async t => {
    const s = sandbox(t)
    const a = s.kernelBranch('feat-a', '>=')
    assert.ok(a.r.ok && a.r.postReviewId, a.log)
    a.land()
    const b = s.kernelBranch('feat-b', '!==')
    assert.ok(b.r.ok && b.r.postReviewId, b.log)
    b.land()
    recordReviewerAuthOutage(
      s.state,
      {
        kind: 'model',
        reviewId: 'kernel-earlier',
        error: LOGIN_PROMPT,
        now: new Date().toISOString(),
      },
      () => {},
    )
    const reviewer = join(s.root, 'reviewer.mjs')
    writeFileSync(reviewer, REJECTING_REVIEWER)
    const landing = s.git(s.repo, 'rev-parse', 'HEAD')
    const args = [
      join(REPO_ROOT, 'scripts/post-land-orchestrator.mts'),
      '--json',
      '--repo-dir',
      s.repo,
    ]
    const p = spawnSync(process.execPath, [...args, '--state-dir', s.state, '--sha', landing], {
      cwd: s.repo,
      env: { ...s.env, KOVO_REDBLUE_DISPATCH_BIN: reviewer },
      encoding: 'utf8',
      timeout: CHILD_HANG_GUARD_MS,
    })
    assert.equal(p.status, 0, p.stderr)
    const kinds = (
      JSON.parse(p.stdout.trim().split('\n').at(-1) ?? '{}').kernelReviews as { kind: string }[]
    ).map(k => k.kind)
    assert.deepEqual(kinds.sort(), ['deferred_auth_outage', 'dispatched'], p.stdout)
    const ledger = join(s.state, 'post-merge-reviews.jsonl')
    const done = () =>
      existsSync(ledger)
        ? readFileSync(ledger, 'utf8')
            .split('\n')
            .filter(Boolean)
            .map(l => JSON.parse(l))
            .filter(r => r.kind === 'review_done')
        : []
    const deadline = Date.now() + 2 * CHILD_HANG_GUARD_MS
    while (done().length < 2) {
      assert.ok(
        Date.now() < deadline,
        `drain incomplete: ${existsSync(ledger) ? readFileSync(ledger, 'utf8') : '(no ledger)'}`,
      )
      await new Promise(r => setTimeout(r, 100))
    }
    assert.deepEqual(
      done()
        .map(r => r.reviewId)
        .sort(),
      [
        `kernel-${a.r.ok ? a.r.postReviewId : ''}`,
        `kernel-${b.r.ok ? b.r.postReviewId : ''}`,
      ].sort(),
    )
    assert.equal(readReviewerHealth(s.state, 'model').status, 'ok')
    // Two rejected reviews of two commits: one p0 fix-forward row each (idempotent per SHA).
    const rows = readBacklog(join(s.state, 'coord-backlog.jsonl'))
    assert.deepEqual(
      rows.map(r => [r.priority, r.urgency, r.status]),
      [
        ['p0', 'interrupt', 'open'],
        ['p0', 'interrupt', 'open'],
      ],
    )
  })
})

describe('idempotent p0 fix-forward filing', () => {
  test('one open coord-backlog row per reviewed commit SHA; a closed row re-files as -r2', t => {
    const state = tmp(t, 'kovo-p0ff-')
    const sha = 'd'.repeat(40)
    const input = {
      id: 'r305-post-merge-r305-x-dddddddddddd',
      source: 'kernel-post-merge-review',
      track: 'systemic',
      priority: 'p0' as const,
      urgency: 'interrupt' as const,
      files: [IMPL],
      summary: 'Fix-forward: async R3-05 review REJECTED',
      ref: 'post-merge-reviews:kernel-r305-x',
      allowKernel: true,
    }
    const now = '2026-12-16T00:00:00.000Z'
    assert.equal(fileP0FixForward(state, input, sha, now), input.id)
    assert.equal(fileP0FixForward(state, input, sha, now), input.id, 'same SHA dedupes')
    assert.equal(
      fileP0FixForward(state, { ...input, id: 'other-id', summary: 'other' }, sha, now),
      input.id,
      'keyed by SHA, not id',
    )
    const file = join(state, 'coord-backlog.jsonl')
    assert.equal(readBacklog(file).length, 1)
    assert.ok(readBacklog(file)[0]?.ref?.endsWith(`@${sha}`))
    mutateBacklog(file, items => ({
      items: doneItems(items, [input.id], null, now).items,
      result: null,
    }))
    assert.equal(fileP0FixForward(state, input, sha, now), `${input.id}-r2`)
    assert.equal(readBacklog(file).filter(i => i.status !== 'done').length, 1)
  })
})
