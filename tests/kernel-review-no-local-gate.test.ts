/**
 * Devbox load-125 P0: a kernel review (redblue loop + async post-merge review) runs no heavy gate on the host.
 *   - static: neither driver carries a code string (comments excluded) naming `worker-gate`, `run-fast-tests` or a
 *     `tsc` command; the approval preflight goes through lib/redblue-pool-preflight.mts, whose only runner is the
 *     pool primitive `poolRemoteRun`; the reviewer / author prompts never ask the session to run them;
 *   - real process: an approving redblue run places the preflight on a pool node at HEAD (fake pool-scheduler), no
 *     eligible node is `inconclusive` exit 75 (nothing runs here).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LOOP = join(REPO_ROOT, 'scripts/kernel-redblue-loop.mjs')
const REVIEW = join(REPO_ROOT, 'scripts/lib/kernel-post-merge-review.mts')
const POOL_PREFLIGHT = join(REPO_ROOT, 'scripts/lib/redblue-pool-preflight.mts')
const FAKE_POOL = join(REPO_ROOT, 'tests/helpers/fake-pool-scheduler.mts')
const BYPASS = 'k9-no-local-gate-fp'
/** Per real-process child; a hang guard, not a latency budget. */
const CHILD_HANG_GUARD_MS = 30_000
const HEAVY_GATE_RE = /worker-gate|run-fast-tests|(?:^|[\s'"`(])(?:npx\s+)?tsc(?:\s|$)/

/** Every string literal / template fragment in `file`'s code (comments are not code). */
function codeStrings(file: string): string[] {
  const src = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
  const out: string[] = []
  const walk = (n: ts.Node): void => {
    if (
      ts.isStringLiteralLike(n) ||
      ts.isTemplateHead(n) ||
      ts.isTemplateMiddle(n) ||
      ts.isTemplateTail(n)
    )
      out.push(n.text)
    n.forEachChild(walk)
  }
  walk(src)
  return out
}

test('static: the review drivers name no heavy gate in code; the preflight is pool-only', () => {
  for (const file of [LOOP, REVIEW]) {
    const hits = codeStrings(file).filter(s => HEAVY_GATE_RE.test(s))
    assert.deepEqual(hits, [], `${file} spawns or asks for a host gate`)
  }
  const loopSrc = readFileSync(LOOP, 'utf8')
  assert.match(
    loopSrc,
    /import \{ POOL_PREFLIGHT_GATE, runPoolPreflight \} from '\.\/lib\/redblue-pool-preflight\.mts'/,
  )
  const pool = readFileSync(POOL_PREFLIGHT, 'utf8')
  assert.doesNotMatch(
    pool,
    /node:child_process|spawnSync|execSync|execFile/,
    'the pool preflight never spawns locally',
  )
  assert.match(pool, /await poolRemoteRun\(o\.worktree, pool, job\)/)
})

test('static: reviewer and author prompts never ask the session to run tsc or worker-gate.sh', async () => {
  const mod = (await import(pathToFileURL(LOOP).href)) as {
    buildReviewerPrompt: (i: Record<string, unknown>) => string
    buildAuthorPrompt: (i: Record<string, unknown>) => string
  }
  const base = {
    base: 'main',
    bypassId: BYPASS,
    round: 1,
    maxRounds: 1,
    verdictFile: '/x/v.json',
    reviewerModel: 'claude-opus-5-5',
  }
  const prompts = [
    mod.buildReviewerPrompt({ ...base, reviewId: 'k9-gate-r1', receipt: ['## receipt'] }),
    mod.buildAuthorPrompt({
      base: 'main',
      round: 1,
      findings: [],
      gateFailures: ['x'],
      fuzzTest: 'tests/f.test.ts',
    }),
    mod.buildAuthorPrompt({
      base: 'main',
      round: 1,
      fuzzFailure: ['x'],
      fuzzTest: 'tests/f.test.ts',
    }),
  ]
  for (const p of prompts) {
    assert.doesNotMatch(p, HEAVY_GATE_RE)
    assert.match(p, /pool node/)
  }
})

function gitEnv(root: string, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'r305',
    GIT_AUTHOR_EMAIL: 'r305@test.local',
    GIT_COMMITTER_NAME: 'r305',
    GIT_COMMITTER_EMAIL: 'r305@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: join(root, 'home'),
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_GATE_STATE_DIR: join(root, 'state'),
    KOVO_R305_POOL_SCHEDULER_BIN: FAKE_POOL,
    KOVO_FAKE_POOL_LOG: join(root, 'pool.jsonl'),
    ...extra,
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'NODE_TEST_CONTEXT', 'CI']) {
    if (!(k in extra)) delete env[k]
  }
  return env
}
const poolCalls = (root: string): string[][] => {
  const f = join(root, 'pool.jsonl')
  return existsSync(f)
    ? readFileSync(f, 'utf8')
        .split('\n')
        .filter(Boolean)
        .map(l => JSON.parse(l) as string[])
    : []
}

/** A kernel-branch worktree whose stub gate scripts record where they ran, plus an approving reviewer stand-in. */
function approvingLoop(t: TestContext, extra: Record<string, string> = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-no-local-gate-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const wt = join(root, 'wt')
  for (const d of [join(wt, 'scripts'), join(wt, 'tests'), join(root, 'home'), join(root, 'state')])
    mkdirSync(d, { recursive: true })
  const env = gitEnv(root, extra)
  const git = (...a: string[]) => {
    const r = spawnSync('git', a, { cwd: wt, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${a.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  writeFileSync(join(wt, 'tests/kernel-property-fn-fp-fuzzer.test.ts'), '// stub\n')
  writeFileSync(join(wt, 'scripts/check-kernel-review.ts'), 'process.exitCode = 0\n')
  // Runs only where the pool command runs: a marker in the worktree would mean this host ran it.
  writeFileSync(
    join(wt, 'scripts/worker-gate.sh'),
    'touch .gate-ran-here\necho "STUB_GATE base=$KOVO_GATE_BASE_REF"\nexit 0\n',
  )
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const mainSha = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'kernel-branch')
  writeFileSync(join(wt, 'README.md'), 'landing\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'landing')
  const head = git('rev-parse', 'HEAD')
  const bin = join(root, 'mock-dispatch.mjs')
  writeFileSync(
    bin,
    [
      "import { mkdirSync, writeFileSync } from 'node:fs'",
      "import { execFileSync } from 'node:child_process'",
      "mkdirSync('tests/parity/corpus', { recursive: true })",
      `writeFileSync('tests/parity/corpus/${BYPASS}.json', JSON.stringify({ id: '${BYPASS}', side: 'fp', expected: { confirmed: false } }))`,
      "mkdirSync('tests/parity/pin-signatures', { recursive: true })",
      `if (!process.env.KOVO_FAKE_SKIP_PIN) writeFileSync('tests/parity/pin-signatures/${BYPASS}.json', JSON.stringify({ id: '${BYPASS}', signature: 's/r' }))`,
      "execFileSync('git', ['add', '-A'])",
      `execFileSync('git', ['commit', '-q', '--no-verify', '-m', 'test(parity): case\\n\\nReviewed-by: claude-opus-5-5 ${BYPASS}'])`,
      "writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'APPROVED', findings: [] }))",
      "console.log('[dispatch-worker] DONE status=clean exit=0 mode=implement')",
    ].join('\n'),
  )
  const r = spawnSync(
    process.execPath,
    [
      LOOP,
      '--worktree',
      wt,
      '--base',
      mainSha,
      '--bypass-id',
      BYPASS,
      '--max-rounds',
      '1',
      '--max-fuzz-fixes',
      '0',
      '--fuzz-attested',
      head,
      '--log-dir',
      join(root, 'logs'),
    ],
    {
      cwd: wt,
      encoding: 'utf8',
      timeout: CHILD_HANG_GUARD_MS,
      env: { ...env, KOVO_REDBLUE_DISPATCH_BIN: bin },
    },
  )
  return { r, root, wt, mainSha, reviewedHead: git('rev-parse', 'HEAD') }
}

test('real process: the approval preflight runs on a pool node at HEAD, never on this host', t => {
  const { r, root, wt, mainSha, reviewedHead } = approvingLoop(t)
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /^\[kernel-redblue\] DONE status=approved exit=0 /)
  const calls = poolCalls(root)
  assert.deepEqual(calls.find(a => a[0] === 'pick')?.slice(0, 5), [
    'pick',
    '--job',
    'worker-gate',
    '--exclude-node',
    'local',
  ])
  const exec = calls.find(a => a[0] === 'remote-exec') ?? []
  assert.equal(
    exec[exec.indexOf('--base-ref') + 1],
    reviewedHead,
    'the gate runs at the reviewed HEAD',
  )
  assert.match(
    exec[exec.indexOf('--cmd') + 1] ?? '',
    new RegExp(
      `KOVO_GATE_BASE_REF='${mainSha}' timeout -k 10 \\d+ bash scripts/worker-gate\\.sh --preflight`,
    ),
  )
  assert.ok(!existsSync(join(wt, '.gate-ran-here')), 'no gate ran in the local worktree')
  const log = readFileSync(join(root, 'logs', 'preflight-r1.log'), 'utf8')
  assert.match(log, /^node=fake-node-1\n[\s\S]*STUB_GATE base=[0-9a-f]{40}/)
})

test('real process: a saturated pool is waited out (re-pick), then the preflight runs on the placed node', t => {
  const { r, root, wt } = approvingLoop(t, { KOVO_FAKE_POOL_PICK: 'wait:1' })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /^\[kernel-redblue\] DONE status=approved exit=0 /)
  const calls = poolCalls(root)
  assert.equal(calls.filter(a => a[0] === 'pick').length, 2, 'one wait, then one placing re-pick')
  assert.equal(calls.filter(a => a[0] === 'remote-exec').length, 1)
  assert.ok(!existsSync(join(wt, '.gate-ran-here')), 'no gate ran in the local worktree')
})

test('real process: an approval without its pin signature fails fast, before any pool placement', t => {
  const { r, root, wt } = approvingLoop(t, { KOVO_FAKE_SKIP_PIN: '1' })
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /^\[kernel-redblue\] DONE status=exhausted exit=1 rounds=1 /)
  assert.ok(r.stdout.includes(`tests/parity/pin-signatures/${BYPASS}.json missing`), r.stdout)
  assert.deepEqual(
    poolCalls(root),
    [],
    'no pool pick or remote preflight for a certain pin failure',
  )
  assert.ok(!existsSync(join(wt, '.gate-ran-here')))
})

test('real process: a pick naming no remote node is inconclusive exit 75 (no local fallback, no rejection)', t => {
  const { r, root, wt } = approvingLoop(t, { KOVO_FAKE_POOL_PICK: 'local' })
  assert.equal(r.status, 75, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /^\[kernel-redblue\] DONE status=inconclusive exit=75 rounds=1 /)
  assert.match(r.stdout, /pick returned no remote placement/)
  assert.ok(!poolCalls(root).some(a => a[0] === 'remote-exec'))
  assert.ok(!existsSync(join(wt, '.gate-ran-here')))
})
