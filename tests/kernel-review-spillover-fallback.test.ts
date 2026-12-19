/**
 * R3-05 spillover reviewer node-pin fallback (scripts/lib/kovo-dispatch-kernel-review.mjs `runReviewPass` via
 * scripts/lib/kernel-review-spillover-fallback.mts): an AUTOMATIC Gemini spillover reviewer pinned to an AgY node the
 * pool cannot place (the real post-job-placement `runNodePinnedSession` -> `POST_JOB_NODE_PIN_UNAVAILABLE ... reason=
 * pick: pool_saturated`) first hops to the next qualified AgY node (`KERNEL_REVIEW_SPILLOVER_NODE_FALLBACK`); when that
 * node is saturated too it re-runs the pass ONCE on unpinned `claude-opus-5-5` (fresh session, Opus-briefed prompt,
 * Opus `Author-model:` attestation) and logs `KERNEL_REVIEW_SPILLOVER_FALLBACK`; an explicit `--review-model neon`
 * pin stays fail-closed. Real chain end to end: the fixture repo's `scripts/dispatch-worker.mjs` stand-in, the real
 * check-kernel-review.ts gates and `train-parity` child; only the pool scheduler's `pick` answer is scripted.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const krv = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)
const pjp = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/post-job-placement.mts')).href)
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const POOL_SCHEDULER = join(REPO_ROOT, 'scripts/pool-scheduler.mjs')
const OPUS = 'claude-opus-5-5'
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const CASE_ID = 'fp-spillover-fallback-case'

/** The Opus session stand-in: records argv + prompt, commits an FP pin + signature, prints a `pass` verdict. */
const WORKER = `import { execFileSync } from 'node:child_process'
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const arg = f => process.argv[process.argv.indexOf(f) + 1]
const wt = arg('--worktree')
const prompt = readFileSync(arg('--prompt-file'), 'utf8')
appendFileSync(process.env.KOVO_TEST_SESSIONS, JSON.stringify({ argv: process.argv.slice(2), prompt }) + '\\n')
const git = (...a) => execFileSync('git', ['-C', wt, '-c', 'user.name=e2e', '-c', 'user.email=e2e@t', ...a])
for (const dir of ['corpus', 'pin-signatures']) mkdirSync(join(wt, 'tests/parity', dir), { recursive: true })
writeFileSync(join(wt, 'tests/parity/corpus/${CASE_ID}.json'), JSON.stringify({ id: '${CASE_ID}', side: 'fp', expected: { confirmed: false } }))
writeFileSync(join(wt, 'tests/parity/pin-signatures/${CASE_ID}.json'), JSON.stringify({ id: '${CASE_ID}', signature: 'alpha/boundary' }))
git('add', '-A')
git('commit', '-q', '-m', 'test: pin ${CASE_ID}\\n\\nAuthor-model: ${OPUS}')
console.log('[dispatch-worker] DONE status=clean exit=0')
console.log('KERNEL_REVIEW_VERDICT ' + JSON.stringify({ bypassCaseId: '${CASE_ID}', verdict: 'pass', summary: 'zero boundary pinned' }))
`
const CHECK_WRAPPER = `import { spawnSync } from 'node:child_process'
const argv = [${JSON.stringify(CHECKER)}, ...process.argv.slice(2), '--root', process.cwd()]
process.exitCode = spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1
`
const agyNode = (node: string, account: string, pct: number) => ({
  node,
  online: true,
  agyVersion: '1.0.0',
  signedIn: true,
  account,
  accountMasked: null,
  geminiRemainingPct: pct,
  updatedAt: '2026-12-11T00:00:00.000Z',
})

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krv-spillover-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, wt, state] = [join(root, 'repo'), join(root, 'wt', 'feat'), join(root, 'state')]
  const sessions = join(root, 'sessions.jsonl')
  writeFileSync(sessions, '')
  mkdirSync(state)
  // Summed Gemini quota >= 100% across distinct subscriptions: auto selects neon pinned to kw-a.
  const nodes = [agyNode('kw-a', 'acct-a', 60), agyNode('kw-b', 'acct-b', 45)]
  writeFileSync(join(state, 'agy-nodes.json'), JSON.stringify({ nodes }))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'krv-spill',
    GIT_AUTHOR_EMAIL: 'krv-spill@test.local',
    GIT_COMMITTER_NAME: 'krv-spill',
    GIT_COMMITTER_EMAIL: 'krv-spill@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: state,
    KOVO_STATE_DIR: state,
    KOVO_TEST_SESSIONS: sessions,
  }
  for (const k of [
    'GIT_DIR',
    'GIT_WORK_TREE',
    'GIT_INDEX_FILE',
    'KOVO_COMPUTE_POOL',
    'KOVO_POOL_OFF',
    'CI',
  ])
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
  // A pool-served repo (placement reads POOL_REPO_GENESIS from the object store).
  git(repo, 'fetch', '-q', '--no-tags', REPO_ROOT, pjp.POOL_REPO_GENESIS)
  write(repo, 'tsconfig.json', readFileSync(join(REPO_ROOT, 'tsconfig.json'), 'utf8'))
  write(repo, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [IMPL] }))
  write(repo, 'scripts/dispatch-worker.mjs', WORKER)
  write(repo, 'scripts/check-kernel-review.ts', CHECK_WRAPPER)
  write(repo, IMPL, fn('>'))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const base = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat', wt, 'main')
  write(wt, IMPL, fn('>='))
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'feat: kernel change')
  const job = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    localWorktree: wt,
    baseSha: base,
  }
  /**
   * The pool scheduler's `pick` answers: the node-pinned pick (`--node-name`) is saturated; an unpinned pick has no
   * eligible remote (so the session runs on the dispatcher host). Every other spawn (git, gates, sessions) is real.
   */
  const picks: string[][] = []
  const spawn = (cmd: string, args: readonly string[], opts: SpawnSyncOptions) => {
    if (args[0] === POOL_SCHEDULER && args[1] === 'pick') {
      picks.push([...args])
      const d = args.includes('--node-name')
        ? { action: 'wait', reason: 'pool_saturated' }
        : { action: 'wait', reason: 'no_eligible_node' }
      return { status: 0, stdout: `${JSON.stringify(d)}\n`, stderr: '' }
    }
    return spawnSync(cmd, args, opts)
  }
  const run = (extra: Record<string, unknown> = {}) => {
    const lines: string[] = []
    const r = krv.runKernelReviewChain(
      { ...job, ...extra },
      { repoRoot: repo, env, say: (l: string) => lines.push(l), spawnSync: spawn },
    ) as { ok: boolean; reason?: string }
    const runs = readFileSync(sessions, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as { argv: string[]; prompt: string })
    return { r, log: lines.join('\n'), runs, picks }
  }
  return { root, repo, env, job, git, run }
}

const flag = (argv: string[], f: string) => (argv.includes(f) ? argv[argv.indexOf(f) + 1] : null)
const UNAVAILABLE =
  /POST_JOB_NODE_PIN_UNAVAILABLE job=feat kind=kernel-review node=kw-a reason=pick: pool_saturated/
const NODE_HOP =
  /KERNEL_REVIEW_SPILLOVER_NODE_FALLBACK job=feat from=kw-a to=kw-b model=gemini-4-neon-high reason=pool_saturated/g
const FALLBACK =
  /KERNEL_REVIEW_SPILLOVER_FALLBACK job=feat from=kw-b to=claude-opus-5-5 reason=pool_saturated/g

describe('kernel review spillover node-pin fallback', () => {
  test('real job-done defaults to Opus with 105% Gemini quota', t => {
    const { root, repo, env, job } = setup(t)
    const ctx = join(root, 'ctx.json')
    writeFileSync(
      ctx,
      JSON.stringify({
        repoRoot: repo,
        resultsDir: root,
        jobs: { feat: { ...job, kernelReview: true, allowKernel: true, kernelReviewMode: 'sync' } },
      }),
    )
    const proc = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'), 'job-done', '--ctx', ctx],
      {
        cwd: repo,
        env: {
          ...env,
          JOB_NAME: 'feat',
          JOB_EXIT: '0',
          JOB_NODE: 'local',
          JOB_LOG: '',
          KOVO_POOL_OFF: '1',
        },
        encoding: 'utf8',
        // Contention-safe ceiling: a real `node kovo-dispatch.mjs job-done` cold start under gate load (the work is fast).
        timeout: 30_000,
      },
    )
    assert.ifError(proc.error)
    assert.equal(proc.status, 0, proc.stderr)
    assert.match(
      proc.stderr,
      /KERNEL_REVIEW_MODEL_SELECTED model=claude-opus-5-5 reason=default_opus/,
    )
    assert.doesNotMatch(proc.stderr, /KERNEL_REVIEW_SPILLOVER/)
    const result = JSON.parse(readFileSync(join(root, 'feat.json'), 'utf8'))
    assert.equal(result.exit, 0, proc.stderr)
    assert.match(proc.stderr, /KERNEL_REVIEW_PASS job=feat files=1/)
  })

  test('explicit auto hops between saturated AgY nodes, then passes with an unpinned Opus review', t => {
    const s = setup(t)
    const { r, log, runs, picks } = s.run({ reviewModel: 'auto' })
    assert.equal(r.ok, true, `${r.reason ?? ''}\n${log}`)
    assert.match(
      log,
      /KERNEL_REVIEW_MODEL_SELECTED model=gemini-4-neon-high reason=summed_gemini_quota_spillover/,
    )
    assert.match(log, UNAVAILABLE)
    assert.equal(log.match(NODE_HOP)?.length, 1, log)
    assert.equal(log.match(FALLBACK)?.length, 1, log)
    assert.ok(
      log.indexOf('KERNEL_REVIEW_SPILLOVER_NODE_FALLBACK') <
        log.indexOf('KERNEL_REVIEW_SPILLOVER_FALLBACK'),
    )
    assert.ok(
      log.indexOf('POST_JOB_NODE_PIN_UNAVAILABLE') <
        log.indexOf('KERNEL_REVIEW_SPILLOVER_FALLBACK'),
    )
    // One pinned pick on kw-a, one on kw-b, then the fallback session placed without a node pin.
    assert.equal(flag(picks[0], '--node-name'), 'kw-a')
    assert.equal(flag(picks[1], '--node-name'), 'kw-b')
    assert.ok(
      picks.slice(2).every(a => !a.includes('--node-name')),
      JSON.stringify(picks),
    )
    // One fresh Opus session (no neon session ever ran), briefed and pinned as the Opus reviewer.
    assert.equal(runs.length, 1)
    assert.equal(flag(runs[0].argv, '--expected-model'), OPUS)
    assert.match(
      runs[0].prompt,
      /You are an INDEPENDENT fresh-session reviewer \(`claude-opus-5-5`\)/,
    )
    assert.doesNotMatch(runs[0].prompt, /gemini-4-neon-high/)
    assert.match(log, /KERNEL_REVIEW_PASS job=feat files=1/)
    const trailers = s.git(s.repo, 'log', '-1', '--format=%(trailers:only,unfold)', 'agents/feat')
    assert.match(trailers, new RegExp(`^Reviewed-by: ${OPUS} ${CASE_ID}$`, 'm'))
    assert.match(trailers, new RegExp(`^Author-model: ${OPUS}$`, 'm'))
  })

  test('explicit --review-model neon on a saturated pinned node stays fail-closed (no fallback, no session)', t => {
    const s = setup(t)
    const { r, log, runs } = s.run({ reviewModel: 'neon' })
    assert.equal(r.ok, false)
    assert.match(
      log,
      /KERNEL_REVIEW_MODEL_SELECTED model=gemini-4-neon-high reason=explicit_neon .*node=kw-a/,
    )
    assert.match(log, UNAVAILABLE)
    assert.doesNotMatch(log, /KERNEL_REVIEW_SPILLOVER_FALLBACK/)
    assert.match(r.reason ?? '', /reviewer exit=1: .*POST_JOB_NODE_PIN_UNAVAILABLE/s)
    assert.equal(runs.length, 0)
    assert.doesNotMatch(log, /KERNEL_REVIEW_PASS/)
  })
})
