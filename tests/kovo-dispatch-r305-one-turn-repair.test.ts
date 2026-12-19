import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runKernelReviewOverlap } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'

// Untyped .mjs dispatcher libs: loaded dynamically (no declaration files).
const lib = (name: string) => import(new URL(`../scripts/lib/${name}.mjs`, import.meta.url).href)
const { kernelGuardJobCtx } = await lib('kovo-dispatch-kernel-guard')
const { premergeJobCtx } = await lib('kovo-dispatch-preflight-review')
const dispatcher = fileURLToPath(new URL('../scripts/kovo-dispatch.mjs', import.meta.url))
const checker = new URL('../scripts/check-kernel-review.ts', import.meta.url).href
const kernelFile = 'src/server/kernel/oracles/fixture.ts'
const caseId = 'r305-repair-fixture'
const branch = 'agents/fixture'
const model = 'claude-opus-5-5'
const counterexample = 'Empty input must remain outside the accepted domain'
/** Hang guard for one dispatcher job-done run (not a latency budget; see `run`). */
const DISPATCHER_HANG_GUARD_MS = 60_000

/** A leased DAG implement job on the synchronous R3-05 lane (--sync-kernel-review), as kovo-dispatch builds it. */
const leasedPlanJob = {
  mode: 'implement',
  kernelReview: true,
  syncKernelReview: true,
  lease: [kernelFile],
}

/**
 * Session process fixture for the dispatcher transport. Git and the kernel gates run for real: the first review
 * rejects with a concrete counterexample; the one-turn author repair strays out of lease, then restores the file.
 */
const session = `
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const arg = option => process.argv[process.argv.indexOf(option) + 1]
const worktree = arg('--worktree')
const prompt = readFileSync(arg('--prompt-file'), 'utf8')
assert.equal(arg('--expected-model'), ${JSON.stringify(model)})
assert.equal(arg('--mode'), 'implement')
const repair = prompt.startsWith('# Kernel review auto-revision')
const prompts = process.env.TEST_SESSION_LOG
appendFileSync(prompts, JSON.stringify({ repair, prompt, file: arg('--prompt-file') }) + '\\n')
const git = (...args) => execFileSync('git', args, { cwd: worktree })
const commit = message => {
  git('add', '-A')
  git('commit', '-qm', message)
}
if (repair) {
  assert.match(prompt, /Empty input must remain outside the accepted domain/)
  assert.match(prompt, /Only these job lease globs are authorized/)
  const stray = join(worktree, 'unleased.txt')
  writeFileSync(stray, 'temporarily outside scope')
  commit('stray edit')
  git('rm', 'unleased.txt')
  commit('restore scope in net diff')
  writeFileSync(join(worktree, ${JSON.stringify(kernelFile)}), 'export const acceptsEmpty = false\\nexport const contractVersion = 2\\n')
  commit('repair the fixture')
  process.exit(0)
}
console.log('[dispatch-worker] DONE status=error exit=1')
console.log('--- result ---')
console.log('KERNEL_REVIEW_VERDICT ' + JSON.stringify({
  verdict: 'reject', bypassCaseId: ${JSON.stringify(caseId)}, summary: 'A contract counterexample',
  counterexample: ${JSON.stringify(counterexample)},
}))
process.exit(1)
`

function run(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-r305-repair-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const worktree = join(root, 'worktree')
  const state = join(root, 'state')
  const resultsDir = join(root, 'results')
  const trace = join(root, 'sessions.jsonl')
  for (const dir of [repo, state, resultsDir]) mkdirSync(dir)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_AUTHOR_NAME: 'fixture',
    GIT_AUTHOR_EMAIL: 'fixture@example.test',
    GIT_COMMITTER_NAME: 'fixture',
    GIT_COMMITTER_EMAIL: 'fixture@example.test',
    KOVO_GATE_STATE_DIR: state,
    KOVO_STATE_DIR: state,
    KOVO_POOL_OFF: '1',
    KOVO_TMPDIR: root,
    JOB_NAME: 'fixture',
    JOB_EXIT: '0',
    JOB_LOG: '',
    JOB_NODE: 'local',
    TEST_SESSION_LOG: trace,
  }
  for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[key]
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', args, { cwd, env, encoding: 'utf8' }).trim()
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  git(repo, 'init', '-qb', 'main')
  write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [kernelFile] }))
  write('scripts/dispatch-worker.mjs', session)
  write('tsconfig.json', '{}')
  write(
    'scripts/check-kernel-review.ts',
    `import { main } from ${JSON.stringify(checker)}
process.exitCode = main([...process.argv.slice(2), '--root', process.cwd()])
`,
  )
  write(kernelFile, 'export const acceptsEmpty = false\nexport const contractVersion = 1\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-qm', 'base')
  const baseSha = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'worktree', 'add', '-qb', branch, worktree)
  writeFileSync(
    join(worktree, kernelFile),
    'export const acceptsEmpty = true\nexport const contractVersion = 2\n',
  )
  git(worktree, 'commit', '-qam', 'relax the contract')
  const ctx = join(root, 'ctx.json')
  writeFileSync(
    ctx,
    JSON.stringify({
      repoRoot: repo,
      resultsDir,
      jobs: {
        fixture: {
          stream: 'fixture',
          mode: 'implement',
          branch,
          baseSha,
          localWorktree: worktree,
          // The production job-done ctx producer (kovo-dispatch executePlan): the DAG lease reaches the review.
          ...kernelGuardJobCtx(leasedPlanJob, premergeJobCtx(leasedPlanJob, null)),
        },
      },
    }),
  )
  // One job-done run spawns several node children (two sessions, check-kernel-review gates) plus git: ~1s idle, but CPU-bound, so gate concurrency stretches it past any tight wall-clock budget. The
  // deadline only guards a hung dispatcher; it must never act as a latency assertion.
  const result = spawnSync(process.execPath, [dispatcher, 'job-done', '--ctx', ctx], {
    cwd: repo,
    env,
    encoding: 'utf8',
    timeout: DISPATCHER_HANG_GUARD_MS,
  })
  assert.equal(result.status, 0, result.error?.message ?? result.stderr)
  const row = JSON.parse(readFileSync(join(resultsDir, 'fixture.json'), 'utf8'))
  const sessions = readFileSync(trace, 'utf8')
    .trim()
    .split('\n')
    .map(line => JSON.parse(line))
  return { row, sessions, log: result.stderr }
}

test('the repair audit rejects an out-of-lease commit even when a later commit restores the file', t => {
  const { row, sessions, log } = run(t)
  assert.equal(row.detail, 'kernel-review-failed')
  assert.deepEqual(
    sessions.map(s => s.repair),
    [false, true],
  )
  assert.match(log, /KERNEL_REVIEW_AUTO_REPAIR_FAIL .*out-of-lease paths.*unleased\.txt/)
})

test('overlap checks the final reviewed head after observing the repair commit', async () => {
  const job = { stream: 'fixture', branch, kernelReviewCounterexampleRepairHead: 'repair' }
  for (const observed of ['repair', 'foreign']) {
    let head = 'initial'
    let reviews = 0
    let checks = 0
    const result = await runKernelReviewOverlap(job, {
      repoRoot: '.',
      say: () => {},
      recheckFlake: () => assert.fail('no pre-review guard failure'),
      reviewFailureDetail: 'kernel-review-failed',
      git: (_cwd, args) => ({ code: 0, stdout: args[0] === 'rev-parse' ? head : '', stderr: '' }),
      runReview: () => {
        reviews++
        head = 'reviewed'
        return { ok: true, head }
      },
      startPreEnqueue: async () => {
        checks++
        return {
          headStart: head,
          headEnd: checks === 1 ? observed : head,
          startedAt: 0,
          finishedAt: 1,
          pre: {
            ok: true,
            tsc: 'ok',
            elapsedMs: 1,
            selected: 0,
            deferredBuild: 0,
            selection: 'scoped',
          },
        }
      },
    })
    assert.equal(reviews, 1)
    assert.equal(checks, observed === 'repair' ? 2 : 1)
    assert.equal(result.review.ok, observed === 'repair')
  }
})
