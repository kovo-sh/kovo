/**
 * R3-05 post-merge kernel lane ordering contract: on a kernel-lane auto-merge job, ENQUEUE_AUTOFIX (which commits
 * regenerated `scripts/kernel-manifest.json` / `scripts/fast-test-timings.json` on the branch) runs BEFORE the lane
 * stamps + attests `Post-review: pending`, and the pre-enqueue check is bound to the attested head (a head-bound
 * check never autofixes). The branch tip the merge admission compares (`row.sha`) therefore equals the job-done
 * `attestedHead`, so MERGE_REFUSED_UNATTESTED (seen live: attested 2edc138ade2d, autofix tip 49f4f08335d1) cannot
 * recur. Real git, the real job-done hook, the real post-merge lane + range checker; only the autofix is a stand-in
 * that moves the branch exactly as `enqueue-autofix.mts` does (one bot commit on the tip).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Fn = (...a: unknown[]) => unknown
const load = async (rel: string): Promise<Record<string, Fn>> =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Record<string, Fn>
const kd = await load('scripts/kovo-dispatch.mjs')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const FUZZ_TEST = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
const TIMINGS = 'scripts/fast-test-timings.json'
const CHECK_WRAPPER = `import { spawnSync } from 'node:child_process'
const argv = [${JSON.stringify(CHECKER)}, ...process.argv.slice(2), '--root', process.cwd()]
process.exitCode = spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1
`

function sandbox(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-attest-autofix-'))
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
    KOVO_POOL_OFF: '1',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'NODE_TEST_CONTEXT', 'CI'])
    delete env[k]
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
  write(repo, TIMINGS, '{}\n')
  write(repo, IMPL, fn('>'))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const base = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat', wt, 'main')
  write(wt, IMPL, fn('>='))
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'feat: kernel boundary change')
  return { root, repo, wt, env, git, write, base }
}

test('ENQUEUE_AUTOFIX commits before the Post-review stamp; job-done attests the final branch tip', async t => {
  const s = sandbox(t)
  const resultsDir = join(s.root, 'results')
  mkdirSync(resultsDir)
  const feat = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    baseSha: s.base,
    localWorktree: s.wt,
    out: null,
    autoMerge: true,
    deferMerge: true,
    kernelReview: true,
    kernelLane: true, // no kernelReviewMode: the post-merge default (R305-POST-MERGE-POLICY a)
    allowKernel: true,
    noPreEnqueueCheck: true, // the real pre-enqueue check runs, its suites skipped ('disabled')
  }
  const ctxFile = join(s.root, 'ctx.json')
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: s.repo, resultsDir, jobs: { feat } }))
  const lines: string[] = []
  const seen: string[] = []
  const authored = s.git(s.wt, 'rev-parse', 'HEAD')
  let autofixTip = ''
  const code = await kd.runJobDoneWithResume(['--ctx', ctxFile], {
    env: { ...s.env, JOB_NAME: 'feat', JOB_EXIT: '0', JOB_NODE: 'local', JOB_LOG: '' },
    stderr: { write: (l: string) => void lines.push(l) },
    preGateOxfmt: () => void seen.push('oxfmt'),
    enqueueAutofix: (i: { branch: string; say: (l: string) => void }) => {
      seen.push('autofix')
      // The generated-only bot commit enqueue-autofix.mts moves the branch to (worktree carried along).
      s.write(s.wt, TIMINGS, '{"tests/x.test.ts":1}\n')
      s.git(s.wt, 'commit', '-q', '-am', 'style(autofix): timings seed 1 before enqueue')
      autofixTip = s.git(s.wt, 'rev-parse', 'HEAD')
      i.say(`ENQUEUE_AUTOFIX branch=${i.branch} result=committed files=${TIMINGS}`)
      return { kind: 'committed', sha: autofixTip, oldSha: authored, files: [TIMINGS] }
    },
  })
  const log = lines.join('')
  assert.equal(code, 0, log)
  const result = JSON.parse(readFileSync(join(resultsDir, 'feat.json'), 'utf8'))
  assert.equal(result.exit, 0, log)
  assert.equal(result.mergePending, true, log)
  assert.deepEqual(seen, ['oxfmt', 'autofix'])
  const autofixAt = log.indexOf('ENQUEUE_AUTOFIX branch=agents/feat')
  const stampAt = log.indexOf('KERNEL_POST_REVIEW_PENDING job=feat')
  assert.ok(autofixAt >= 0 && stampAt > autofixAt, `autofix precedes the stamp:\n${log}`)
  assert.equal(
    log.match(/ENQUEUE_AUTOFIX branch=/g)?.length,
    1,
    'head-bound pre-enqueue never autofixes',
  )
  // The exact merge-admission predicate (kovo-dispatch.mjs MERGE_REFUSED_UNATTESTED): tip === attestedHead.
  const tip = s.git(s.repo, 'rev-parse', 'refs/heads/agents/feat')
  assert.equal(result.attestedHead, tip, log)
  assert.equal(
    s.git(s.repo, 'rev-parse', `${tip}^`),
    autofixTip,
    'stamp sits on the autofix commit',
  )
  assert.equal(s.git(s.repo, 'rev-parse', `${autofixTip}^`), authored)
  const trailers = s.git(s.repo, 'log', '-1', '--format=%(trailers:only,unfold)', tip)
  assert.match(trailers, /^Post-review: pending r305-feat-[0-9a-f]{12}$/m)
  assert.match(log, new RegExp(`PRE_ENQUEUE\\S* job=feat .*skipped=disabled`), log)
})

test('the post-merge lane refuses to stamp a checkout whose index differs from the branch tip', async t => {
  const s = sandbox(t)
  const { runPostMergeKernelLane } = await load('scripts/lib/kernel-async-post-review.mts')
  s.write(s.wt, TIMINGS, '{"stale":1}\n')
  s.git(s.wt, 'add', TIMINGS) // a stale index (ENQUEUE_AUTOFIX_CHECKOUT_STALE) the stamp would commit
  const before = s.git(s.wt, 'rev-parse', 'HEAD')
  const job = { stream: 'feat', branch: 'agents/feat', localWorktree: s.wt, baseSha: s.base }
  const r = runPostMergeKernelLane(job, { repoRoot: s.repo, env: s.env }) as {
    ok: boolean
    reason?: string
  }
  assert.equal(r.ok, false)
  assert.match(String(r.reason), /refusing to stamp/)
  assert.equal(s.git(s.wt, 'rev-parse', 'HEAD'), before, 'nothing stamped')
})
