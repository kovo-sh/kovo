/**
 * R305-FLOOD-HOLISTIC-FIX (c): a final-round P1-only (`ADVISORY`) async R3-05 kernel review settled as
 * `review_error`, which every later landing re-dispatched. Now it settles ONCE: `review_done { R305_ADVISORY }` + an
 * id-less `findings_filed`, one non-cascading p1 coord-backlog row, no P0 finding and no `POST_MERGE_P0` alarm; a
 * second landing launches no review. Real git, the real check-kernel-review.ts, real `post-land-orchestrator.mts` ->
 * dispatcher -> kernel child -> redblue loop processes; only the reviewer session is a stand-in writing a typed
 * verdict file.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { BACKLOG_FILENAME, readBacklog } from '../scripts/lib/coord-backlog.mts'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runPostMergeKernelLane } from '../scripts/lib/kernel-async-post-review.mts'
import { readLedger } from '../scripts/lib/post-merge-review-ledger.mts'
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

type Sandbox = ReturnType<typeof sandbox>

function sandbox(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-kpmr-adv-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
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
    // The review child runs unscoped here: no real transient systemd scope from a test (post-merge-review-spawn.mts).
    KOVO_WORKER_MEM_CAP: '0',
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
  const wt = join(root, 'wt', 'feat-a')
  const branch = 'agents/feat-a'
  git(repo, 'worktree', 'add', '-q', '-b', branch, wt, 'main')
  write(wt, IMPL, fn('>='))
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'feat: kernel boundary >=')
  const job = {
    stream: 'feat-a',
    branch,
    localWorktree: wt,
    baseSha: git(repo, 'rev-parse', 'main'),
  }
  const lines: string[] = []
  const lane = runPostMergeKernelLane(job, { repoRoot: repo, env, say: l => void lines.push(l) })
  assert.ok(lane.ok && lane.postReviewId, lines.join('\n'))
  git(repo, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
  return { root, repo, state, env, git, reviewId: `kernel-${lane.postReviewId}` }
}

test('a final-round P1-only verdict settles once as R305_ADVISORY with a p1 backlog row', async t => {
  const s = sandbox(t)
  const ledger = join(s.state, 'post-merge-reviews.jsonl')
  const reviewer = join(s.root, 'reviewer.mjs')
  const verdict = {
    verdict: 'REJECTED',
    findings: [
      {
        file: IMPL,
        line: 2,
        summary: 'boundary tightening worth a pin',
        classification: 'hardening_advisory',
      },
    ],
  }
  writeFileSync(
    reviewer,
    `import { readFileSync, writeFileSync } from 'node:fs'
const argv = process.argv.slice(2)
const prompt = readFileSync(argv[argv.indexOf('--prompt-file') + 1], 'utf8')
const file = /^VERDICT_FILE: (.+)$/m.exec(prompt)[1].trim()
writeFileSync(file, ${JSON.stringify(JSON.stringify(verdict))})
console.log('[dispatch-worker] DONE status=clean exit=0 mode=implement')
`,
  )
  const orchestrator = join(REPO_ROOT, 'scripts/post-land-orchestrator.mts')
  const land = () => {
    const landing = s.git(s.repo, 'rev-parse', 'HEAD')
    const p = spawnSync(
      process.execPath,
      [orchestrator, '--json', '--repo-dir', s.repo, '--state-dir', s.state, '--sha', landing],
      {
        cwd: s.repo,
        env: { ...s.env, KOVO_REDBLUE_DISPATCH_BIN: reviewer },
        encoding: 'utf8',
        timeout: CHILD_HANG_GUARD_MS,
      },
    )
    assert.equal(p.status, 0, p.stderr)
  }
  const rows = () =>
    readLedger(ledger).records.filter(r => 'reviewId' in r && r.reviewId === s.reviewId)
  land()
  const deadline = Date.now() + 2 * CHILD_HANG_GUARD_MS
  while (!rows().some(r => r.kind === 'review_done' || r.kind === 'review_error')) {
    assert.ok(
      Date.now() < deadline,
      `no review outcome: ${existsSync(ledger) ? readFileSync(ledger, 'utf8') : '(none)'}`,
    )
    await new Promise(r => setTimeout(r, 100))
  }
  const done = rows().find(r => r.kind === 'review_done')
  assert.equal(
    done?.kind === 'review_done' && done.verdict,
    'R305_ADVISORY',
    readFileSync(ledger, 'utf8'),
  )
  assert.ok(!rows().some(r => r.kind === 'review_error'), 'never a review_error')
  const filed = rows().find(r => r.kind === 'findings_filed')
  assert.deepEqual(filed?.kind === 'findings_filed' && filed.ids, [])
  assert.ok(!readLedger(ledger).records.some(r => r.kind === 'finding'), 'no P0 finding')
  const backlog = readBacklog(join(s.state, BACKLOG_FILENAME))
  assert.deepEqual(
    backlog.map(i => [i.priority, i.urgency]),
    [['p1', 'pull']],
  )
  // A later landing never re-runs the settled range.
  s.git(s.repo, 'commit', '-q', '--allow-empty', '-m', 'later landing')
  land()
  const starts = rows().filter(r => r.kind === 'review_started')
  assert.equal(starts.length, 1, 'one review run')
})
