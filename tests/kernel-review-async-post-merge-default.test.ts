/**
 * R3-05 async post-merge default (`DECISION: R305-POST-MERGE-POLICY: a`): a kovo-dispatch kernel job enqueues on a
 * host-stamped `Post-review: pending <id>` instead of waiting on a synchronous Opus reviewer turn, unless it opts into
 * `--sync-kernel-review`; deterministic pre-merge gates still fail it closed; post-land-orchestrator dispatches the
 * independent R3-05 review on landing; open reviews hard-block flips/releases (`check-kernel-review.ts
 * --fail-on-pending`, `check-post-merge-review.mts --fail-on-open`). Real git, the real checkers, the real
 * `kovo-dispatch.mjs job-done`, `post-land-orchestrator.mts`, and redblue loop processes; only the reviewer session is
 * a stand-in (`KOVO_REDBLUE_DISPATCH_BIN`).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  kernelLaneChain,
  kernelReviewModeFor,
  runPostMergeKernelLane,
} from '../scripts/lib/kernel-async-post-review.mts'
import { KERNEL_GUARD_SUITES } from '../scripts/lib/pre-enqueue-static-ratchets.mts'
import { withKernelReviewerHost } from './helpers/review-host-unit.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Mod = Record<string, (...a: unknown[]) => unknown>
const load = async (rel: string): Promise<Mod> =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Mod
const { premergeJobCtx } = await load('scripts/lib/kovo-dispatch-preflight-review.mjs')
const { runKernelReviewChain } = await load('scripts/lib/kovo-dispatch-kernel-review.mjs')
const { parseDispatchArgs } = await load('scripts/kovo-dispatch.mjs')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const FUZZ_TEST = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
/** Per real-process child; a hang guard, not a latency budget. */
const CHILD_HANG_GUARD_MS = 30_000

const CHECK_WRAPPER = `import { spawnSync } from 'node:child_process'
const argv = [${JSON.stringify(CHECKER)}, ...process.argv.slice(2), '--root', process.cwd()]
process.exitCode = spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1
`
/** The independent reviewer stand-in: a structured REJECTED verdict naming the kernel boundary. */
const REJECTING_REVIEWER = `import { writeFileSync } from 'node:fs'
writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'REJECTED', findings: [
  { file: ${JSON.stringify(IMPL)}, line: 2, invariant: 'the clean twin stays unconfirmed', summary: 'zero is admitted' },
] }))
console.log('[dispatch-worker] DONE status=clean exit=0')
`

function sandbox(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-r305-async-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, wt, state, home] = ['repo', 'wt/feat', 'state', 'home'].map(d => join(root, d))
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
  const base = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat', wt, 'main')
  write(wt, IMPL, fn('>='))
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'feat: kernel boundary change')
  const job = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    localWorktree: wt,
    baseSha: base,
  }
  const node = (args: string[], cwd: string, extra: NodeJS.ProcessEnv = {}) =>
    spawnSync(process.execPath, args, {
      cwd,
      env: { ...env, ...extra },
      encoding: 'utf8',
      timeout: CHILD_HANG_GUARD_MS,
    })
  const lane = () => {
    const lines: string[] = []
    const r = runPostMergeKernelLane(job, { repoRoot: repo, env, say: l => void lines.push(l) })
    return { r, log: lines.join('\n') }
  }
  return { root, repo, wt, state, env, git, write, job, node, lane }
}

const trailers = (git: (cwd: string, ...a: string[]) => string, cwd: string, rev = 'HEAD') =>
  git(cwd, 'log', '-1', '--format=%(trailers:only,unfold)', rev)

describe('R3-05 async post-merge default: dispatch side', () => {
  test('real job-done stamps Post-review: pending and passes without any reviewer session', t => {
    const s = sandbox(t)
    const ctx = join(s.root, 'ctx.json')
    const feat = { ...s.job, out: null, autoMerge: false, kernelReview: true, allowKernel: true }
    writeFileSync(ctx, JSON.stringify({ repoRoot: s.repo, resultsDir: s.root, jobs: { feat } }))
    const before = s.git(s.wt, 'rev-parse', 'HEAD')
    const proc = s.node(
      [join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'), 'job-done', '--ctx', ctx],
      s.repo,
      {
        JOB_NAME: 'feat',
        JOB_EXIT: '0',
        JOB_NODE: 'local',
        JOB_LOG: '',
        KOVO_POOL_OFF: '1',
      },
    )
    assert.ifError(proc.error)
    assert.equal(proc.status, 0, proc.stderr)
    const result = JSON.parse(readFileSync(join(s.root, 'feat.json'), 'utf8'))
    assert.equal(result.exit, 0, proc.stderr)
    const id = `r305-feat-${before.slice(0, 12)}`
    assert.match(proc.stderr, new RegExp(`KERNEL_POST_REVIEW_PENDING job=feat id=${id} `))
    assert.doesNotMatch(
      proc.stderr,
      /KERNEL_REVIEW_START|KERNEL_REVIEW_MODEL_SELECTED/,
      'no reviewer turn pre-merge',
    )
    const head = s.git(s.wt, 'rev-parse', 'HEAD')
    assert.equal(s.git(s.wt, 'rev-parse', 'HEAD^'), before, 'one stamp commit on the job head')
    assert.equal(result.attestedHead, head, 'job-done attests the stamped head')
    assert.match(trailers(s.git, s.wt), new RegExp(`^Post-review: pending ${id}$`, 'm'))
    // Merge admission (the range gate) passes; the flip/release backstop stays red until the review closes.
    assert.equal(
      s.node([join(s.wt, 'scripts/check-kernel-review.ts'), '--base', 'main'], s.wt).status,
      0,
    )
    const pending = s.node([CHECKER, '--fail-on-pending', '--json', '--root', s.wt], s.wt)
    assert.equal(pending.status, 1, pending.stdout)
    assert.deepEqual(
      JSON.parse(pending.stdout).open.map((e: { reviewId: string }) => e.reviewId),
      [id],
    )
  })

  test('a re-run on a stamped head is idempotent (no second stamp)', t => {
    const s = sandbox(t)
    const first = s.lane()
    assert.equal(first.r.ok, true, first.log)
    const again = s.lane()
    assert.equal(again.r.ok, true, again.log)
    assert.ok(
      again.r.ok && first.r.ok && again.r.head === first.r.head && again.r.postReviewId === null,
    )
    assert.match(
      again.log,
      /KERNEL_POST_REVIEW_SKIP job=feat files=1 \(range gate already passes\)/,
    )
  })

  test('a red clean-twin fuzzer (deterministic pre-merge gate) fails closed with no stamp', t => {
    const s = sandbox(t)
    const fuzzer =
      "process.stderr.write('CLEAN_TWIN_FP mutant=boundary confirmed\\n'); process.exit(1)\n"
    s.write(s.wt, 'scripts/kernel-clean-twin-fuzzer.mts', fuzzer)
    s.git(s.wt, 'add', '-A')
    s.git(s.wt, 'commit', '-q', '-m', 'test: fuzzer stand-in')
    const before = s.git(s.wt, 'rev-parse', 'HEAD')
    const { r, log } = s.lane()
    assert.equal(r.ok, false, log)
    assert.ok(
      !r.ok && r.detail === 'kernel-review-failed' && /deterministic pre-merge gate/.test(r.reason),
    )
    assert.equal(s.git(s.wt, 'rev-parse', 'HEAD'), before, 'nothing stamped')
    assert.doesNotMatch(trailers(s.git, s.wt), /Post-review:/)
  })

  test('an attempted-but-invalid Reviewed-by is never rescued by the stamp', t => {
    const s = sandbox(t)
    s.git(s.wt, 'commit', '-q', '--allow-empty', '-m', 'review\n\nReviewed-by: self tbd')
    const { r, log } = s.lane()
    assert.equal(r.ok, false, log)
    assert.ok(!r.ok && /still fails after the Post-review stamp/.test(r.reason), log)
  })

  test('--sync-kernel-review keeps the synchronous reviewer chain; the default is post-merge', () => {
    const plan = (extra: object) => ({ mode: 'implement', kernelReview: true, ...extra })
    assert.equal(
      (premergeJobCtx(plan({}), null) as { kernelReviewMode: string }).kernelReviewMode,
      'post-merge',
    )
    const sync = premergeJobCtx(plan({ syncKernelReview: true }), null) as {
      kernelReviewMode: string
    }
    assert.equal(sync.kernelReviewMode, 'sync')
    assert.equal(kernelLaneChain(sync, runKernelReviewChain), runKernelReviewChain)
    assert.equal(kernelLaneChain({}, runKernelReviewChain), runPostMergeKernelLane)
    assert.throws(
      () => kernelLaneChain({ kernelReviewMode: 'later' }, runKernelReviewChain),
      /kernelReviewMode/,
    )
    assert.equal(kernelReviewModeFor(false), 'post-merge')
    const readFile = () => 'brief'
    const argv = [
      '--stream',
      'k',
      '--prompt-file',
      'p.md',
      '--kernel-review',
      '--sync-kernel-review',
      '--sync-kernel-review-reason',
      'human-approved release blocker',
    ]
    assert.equal(
      (parseDispatchArgs(argv, { readFile }) as { syncKernelReview?: boolean }).syncKernelReview,
      true,
    )
    const dag = () =>
      JSON.stringify([{ stream: 'k', promptFile: 'p.md', kernelReview: true, syncKernelReview: 1 }])
    assert.throws(
      () => parseDispatchArgs(['--dag', 'd.json'], { readFile: dag }),
      /syncKernelReview must be a boolean/,
    )
    // The pre-enqueue kernel guard suites still include the parity pin (a deterministic blocking gate).
    assert.ok(KERNEL_GUARD_SUITES.includes('tests/kernel-parity-pin.test.ts'))
  })
})

describe('R3-05 async post-merge default: post-land side', () => {
  test('landing dispatches the async review; REJECT ledgers open P0s + a backlog row and blocks flips', async t => {
    const s = sandbox(t)
    const stamped = s.lane()
    assert.ok(stamped.r.ok && stamped.r.postReviewId, stamped.log)
    const id = stamped.r.ok ? String(stamped.r.postReviewId) : ''
    s.git(s.repo, 'merge', '-q', '--no-ff', '-m', 'Merge agents/feat (merge batch)', 'agents/feat')
    const landing = s.git(s.repo, 'rev-parse', 'HEAD')
    const reviewer = join(s.root, 'reviewer.mjs')
    writeFileSync(reviewer, REJECTING_REVIEWER)
    const orchestrate = () => {
      const args = [
        join(REPO_ROOT, 'scripts/post-land-orchestrator.mts'),
        '--json',
        '--repo-dir',
        s.repo,
      ]
      const p = s.node([...args, '--state-dir', s.state, '--sha', landing], s.repo, {
        KOVO_REDBLUE_DISPATCH_BIN: reviewer,
      })
      assert.equal(p.status, 0, p.stderr)
      return JSON.parse(p.stdout.trim().split('\n').at(-1) ?? '{}')
    }
    const report = orchestrate()
    assert.equal(report.reason, 'no_triggers_file')
    assert.deepEqual(report.kernelReviews, [
      { kind: 'dispatched', id, base: s.git(s.repo, 'rev-parse', 'HEAD^1'), head: landing },
    ])
    const ledger = join(s.state, 'post-merge-reviews.jsonl')
    const rows = () =>
      existsSync(ledger)
        ? readFileSync(ledger, 'utf8')
            .split('\n')
            .filter(Boolean)
            .map(l => JSON.parse(l))
        : []
    const deadline = Date.now() + CHILD_HANG_GUARD_MS
    while (!rows().some(r => r.kind === 'review_done' || r.kind === 'review_error')) {
      assert.ok(Date.now() < deadline, `no outcome: ${JSON.stringify(rows())}`)
      await new Promise(r => setTimeout(r, 100))
    }
    const all = rows()
    const done = all.find(r => r.kind === 'review_done')
    assert.ok(done, JSON.stringify(all))
    assert.equal(done.reviewId, `kernel-${id}`)
    assert.equal(done.verdict, 'R305_REJECTED')
    const p0 = all.filter(r => r.kind === 'finding')
    assert.deepEqual(
      p0.map(f => [f.severity, f.status, f.file, f.line, f.ruleId]),
      [['P0', 'open', IMPL, 2, 'R3-05']],
    )
    const backlog = readFileSync(join(s.state, 'coord-backlog.jsonl'), 'utf8')
    const row = JSON.parse(backlog.trim())
    assert.deepEqual(
      [/^r305-pm-[0-9a-f]{16}$/.test(row.id), row.priority, row.status],
      [true, 'p0', 'open'],
    )
    // Hard flip/release gates: the open P0 and the still-pending kernel post-review both fail closed.
    const pmr = s.node(
      [join(REPO_ROOT, 'scripts/check-post-merge-review.mts'), '--fail-on-open', '--json'],
      s.repo,
    )
    assert.equal(pmr.status, 1, pmr.stdout + pmr.stderr)
    assert.equal(s.node([CHECKER, '--fail-on-pending', '--root', s.repo], s.repo).status, 1)
    // The next landing does not re-review an unfixed rejection.
    assert.deepEqual(orchestrate().kernelReviews, [{ kind: 'awaiting_fix', id }])
  })
})
