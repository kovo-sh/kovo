/**
 * R3-05 reviewer cyber hop (scripts/lib/kovo-dispatch-kernel-review.mjs `runReviewPass` via
 * scripts/lib/kernel-review-cyber-hop.mts): a reviewer session that exits 42 with a fresh GENUINE safety-stop handoff
 * record (the shared classifySyntheticHandoff + nextEscalationModel policy, cyber custody file provisioned) re-runs ONCE
 * as `--model opus-cyber` (dropping `--expected-model`: the cyber tier pins its model from the custody env file) and
 * logs `KERNEL_REVIEW_CYBER_HOP`. Every other exit 42 (model downgrade, fallback credit, no record, cyber custody
 * missing, a stop after the session committed) fails closed without a second session; exit 1 / a reject verdict never
 * hop, and a second exit 42 fails closed without a third session. Real processes end to end: no injected spawn, the chain spawns the fixture repo's
 * `scripts/dispatch-worker.mjs` stand-in (scripted per session) plus the real check-kernel-review.ts gates and the
 * real `train-parity` child; local placement (pool off).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const krv = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')

const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const CASE_ID = 'fp-cyber-hop-case'
type Outcome =
  | 'safety-stop'
  | 'downgrade'
  | 'credit'
  | 'no-record'
  | 'commit-then-stop'
  | 'crash'
  | 'reject'
  | 'pass'

/**
 * The session stand-in: records its argv, then plays the next scripted outcome (`KOVO_TEST_PLAN`, one per session).
 * `pass` commits an FP pin + signature (Author-model trailer only) and ends with a `pass` verdict line. Every exit-42
 * outcome but `no-record` writes a v2 `.kovo-handoff.json` the way dispatch-worker does (`commit-then-stop`: after
 * committing the pin, with the `postCommit` fact).
 */
const WORKER = `import { execFileSync } from 'node:child_process'
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const arg = f => process.argv[process.argv.indexOf(f) + 1]
const wt = arg('--worktree')
const log = process.env.KOVO_TEST_SESSIONS
const n = readFileSync(log, 'utf8').split('\\n').filter(Boolean).length
appendFileSync(log, JSON.stringify(process.argv.slice(2)) + '\\n')
const outcome = process.env.KOVO_TEST_PLAN.split(',')[n]
const git = (...a) => execFileSync('git', ['-C', wt, '-c', 'user.name=e2e', '-c', 'user.email=e2e@t', ...a])
const verdict = v => console.log('KERNEL_REVIEW_VERDICT ' + JSON.stringify({ bypassCaseId: ${JSON.stringify(CASE_ID)}, ...v }))
const commitPin = () => {
  for (const dir of ['corpus', 'pin-signatures']) mkdirSync(join(wt, 'tests/parity', dir), { recursive: true })
  const pin = { id: ${JSON.stringify(CASE_ID)}, side: 'fp', expected: { confirmed: false } }
  writeFileSync(join(wt, 'tests/parity/corpus/${CASE_ID}.json'), JSON.stringify(pin))
  const sig = { id: ${JSON.stringify(CASE_ID)}, signature: 'alpha/boundary' }
  writeFileSync(join(wt, 'tests/parity/pin-signatures/${CASE_ID}.json'), JSON.stringify(sig))
  git('add', '-A')
  git('commit', '-q', '--allow-empty', '-m', 'test: pin ${CASE_ID}\\n\\nAuthor-model: claude-opus-5-5')
}
const STOPS = {
  'safety-stop': { stopKind: 'safety_stop', safetyStops: 1, modelMismatch: 0 },
  'commit-then-stop': { stopKind: 'safety_stop', safetyStops: 1, modelMismatch: 0 },
  downgrade: { stopKind: 'model_downgrade', safetyStops: 0, modelMismatch: 1 },
  credit: { stopKind: 'fallback_credit', safetyStops: 0, modelMismatch: 0, fallbackCredit: 1 },
  'no-record': null,
}
if (outcome in STOPS) {
  const startHead = git('rev-parse', 'HEAD').toString().trim()
  if (outcome === 'commit-then-stop') commitPin()
  const head = git('rev-parse', 'HEAD').toString().trim()
  const postCommit = head === startHead ? {} : { postCommit: { startHead, head, commits: 1 } }
  const record = { schemaVersion: 2, fallbackCredit: null, ...STOPS[outcome], ...postCommit, createdAt: new Date().toISOString() }
  if (STOPS[outcome]) writeFileSync(join(wt, '.kovo-handoff.json'), JSON.stringify(record))
  console.log('[dispatch-worker] DONE status=handoff exit=42')
  process.exit(42)
}
if (outcome !== 'crash') console.log('[dispatch-worker] DONE status=clean exit=0')
if (outcome === 'pass') {
  commitPin()
  verdict({ verdict: 'pass', summary: 'zero boundary pinned' })
} else if (outcome === 'reject') {
  verdict({ verdict: 'reject', summary: 'zero accepted', counterexample: 'boundary-class probe confirmed' })
} else {
  process.exit(1)
}
`
/** The gate argv the chain runs in the branch worktree -> the real checker rooted there. */
const CHECK_WRAPPER = `import { spawnSync } from 'node:child_process'
const argv = [${JSON.stringify(CHECKER)}, ...process.argv.slice(2), '--root', process.cwd()]
process.exitCode = spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1
`

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krv-cyber-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const wt = join(root, 'wt', 'feat')
  const sessions = join(root, 'sessions.jsonl')
  writeFileSync(sessions, '')
  const cyberEnv = join(root, 'anthropic-cyber.env')
  writeFileSync(cyberEnv, 'ANTHROPIC_BASE_URL=http://127.0.0.1:9\n', { mode: 0o600 })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'krv-cyber',
    GIT_AUTHOR_EMAIL: 'krv-cyber@test.local',
    GIT_COMMITTER_NAME: 'krv-cyber',
    GIT_COMMITTER_EMAIL: 'krv-cyber@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: join(root, 'state'),
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_POOL_OFF: '1',
    KOVO_TEST_SESSIONS: sessions,
    KOVO_CYBER_ENV_FILE: cyberEnv,
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'KOVO_COMPUTE_POOL']) delete env[k]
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
  // As in every dispatch worktree (link-worktree-deps.mts): the handoff record never enters a commit.
  writeFileSync(join(repo, '.git/info/exclude'), '.kovo-handoff.json\n')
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
  const run = (plan: Outcome[], extra: Record<string, unknown> = {}) => {
    const lines: string[] = []
    const r = krv.runKernelReviewChain(job, {
      repoRoot: repo,
      env: { ...env, KOVO_TEST_PLAN: plan.join(',') },
      say: (l: string) => lines.push(l),
      ...extra,
    }) as { ok: boolean; reason?: string }
    const argvs = readFileSync(sessions, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as string[])
    return { r, log: lines.join('\n'), argvs }
  }
  return { repo, git, run, cyberEnv }
}

const flag = (argv: string[], f: string) => (argv.includes(f) ? argv[argv.indexOf(f) + 1] : null)
const HOP = /KERNEL_REVIEW_CYBER_HOP job=feat from=opus to=opus-cyber verdict=genuine-safety-stop/g

describe('kernel review reviewer exit-42 cyber hop (one opus-cyber retry per pass)', () => {
  test('exit 42 -> exactly one opus-cyber retry; its pass verdict passes with the opus trailer', t => {
    const s = setup(t)
    const { r, log, argvs } = s.run(['safety-stop', 'pass'])
    assert.equal(r.ok, true, `${r.reason ?? ''}\n${log}`)
    assert.equal(log.match(HOP)?.length, 1, log)
    assert.equal(argvs.length, 2)
    assert.equal(flag(argvs[0], '--expected-model'), krv.KERNEL_REVIEW_MODEL)
    assert.equal(flag(argvs[0], '--model'), null)
    // dispatch-worker refuses --expected-model beside a cyber tier (the custody env file pins the model).
    assert.equal(flag(argvs[1], '--model'), 'opus-cyber')
    assert.equal(flag(argvs[1], '--expected-model'), null)
    assert.match(log, /KERNEL_REVIEW_PASS job=feat files=1/)
    const trailers = s.git(s.repo, 'log', '-1', '--format=%(trailers:only,unfold)', 'agents/feat')
    assert.match(trailers, new RegExp(`^Reviewed-by: ${krv.KERNEL_REVIEW_MODEL} ${CASE_ID}$`, 'm'))
  })

  test('exit 1 never hops to opus-cyber and fails closed', t => {
    const s = setup(t)
    const { r, log, argvs } = s.run(['crash', 'pass'])
    assert.equal(r.ok, false)
    assert.match(r.reason ?? '', /reviewer exit=1/)
    assert.doesNotMatch(log, HOP)
    assert.equal(argvs.length, 1)
  })

  test('a reject verdict never hops to opus-cyber', t => {
    const s = setup(t)
    const { r, log, argvs } = s.run(['reject', 'pass'], { maxKernelReviewRevisions: 0 })
    assert.equal(r.ok, false)
    assert.match(r.reason ?? '', /reviewer rejected/)
    assert.doesNotMatch(log, HOP)
    assert.equal(argvs.length, 1)
  })

  test('a second exit 42 on opus-cyber fails closed without another session', t => {
    const s = setup(t)
    const { r, log, argvs } = s.run(['safety-stop', 'safety-stop', 'pass'])
    assert.equal(r.ok, false)
    assert.match(r.reason ?? '', /reviewer exit=42/)
    assert.equal(log.match(HOP)?.length, 1, log)
    assert.deepEqual(
      argvs.map(a => flag(a, '--model')),
      [null, 'opus-cyber'],
    )
  })

  // pmr-13511eb29e76: only a genuine, pre-commit safety stop with cyber custody hops (shared Tier-1.5 policy).
  const refusals: [string, Outcome, RegExp][] = [
    ['a root-frame model downgrade', 'downgrade', /refused=no-cyber-hop verdict=not-synthetic/],
    [
      'fallback credit (provider capacity)',
      'credit',
      /refused=no-cyber-hop verdict=fallback-credit/,
    ],
    ['an exit 42 without a handoff record', 'no-record', /refused=no-cyber-hop verdict=no-handoff/],
    ['a safety stop after the session committed', 'commit-then-stop', /refused=post-commit/],
  ]
  for (const [label, first, line] of refusals) {
    test(`${label} never hops to opus-cyber and fails closed`, t => {
      const s = setup(t)
      const { r, log, argvs } = s.run([first, 'pass'])
      assert.equal(r.ok, false, log)
      assert.match(r.reason ?? '', /reviewer exit=42/)
      assert.match(log, line)
      assert.doesNotMatch(log, HOP)
      assert.equal(argvs.length, 1)
    })
  }

  test('a genuine safety stop without the cyber custody file never hops', t => {
    const s = setup(t)
    rmSync(s.cyberEnv)
    const { r, log, argvs } = s.run(['safety-stop', 'pass'])
    assert.equal(r.ok, false)
    assert.match(log, /refused=no-cyber-hop verdict=genuine-safety-stop/)
    assert.equal(argvs.length, 1)
  })
})
