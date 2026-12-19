/**
 * A test-only GitHub CI failure fails closed: it skips main-red.lock only when a worker re-run at the run head proved
 * it green (CI_ONLY / LOCAL_GREEN). An unverifiable, inconclusive or absent re-run carries no evidence and locks, as
 * does a reproduction or a non-test job failure; a no-evidence verdict never retires an existing CI lock for the run.
 * main-red.lock's failed_tests= lists only the runner's FAIL verdict files, never GATE_FILE_MS timing keys.
 * Real process: spawns scripts/ci-auto-heal.mjs against a gh shim and a sandbox repo with a stub fast-test runner.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { formatToolchainAttestation } from '../scripts/lib/gate-toolchain-attestation.mts'
import { ciLockVerdict } from '../scripts/lib/ci-heal-local-verify.mts'
import { failedTestsFromLog, parseRedLock } from '../scripts/lib/merge-train-red-lock.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HEAL = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const TS = '2026-12-15T00:00:00.0000000Z'
const JOB = 'fast-tests (2)'
const STEP = 'Run fast hermetic unit suites (shard 2/4, quarantine & orphan enforced)'
const FAILED = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts', 'tests/d.test.ts']
const PASSED = ['tests/p1.test.ts', 'tests/p2.test.ts', 'tests/p3.test.ts']
const CI_TOOLCHAIN = { node: 'v26.14.0', ts: '5.9.3' }
const WORKER_TOOLCHAIN = { ...CI_TOOLCHAIN, node: 'v24.23.0' }
const attested = (toolchain: typeof CI_TOOLCHAIN) => ({ kind: 'attested' as const, toolchain })

/** A GitHub fast-test shard failure as `gh run view --log-failed` prints it: 4 FAIL verdicts + a GATE_FILE_MS line. */
function shardLog(): string {
  const ms = Object.fromEntries([...FAILED, ...PASSED].map((f, i) => [f, 100 + i]))
  return [
    formatToolchainAttestation(attested(CI_TOOLCHAIN)),
    'Fast-test summary (80.1s): 3/7 files passed, 4 failed (10/14 cases passed)',
    `GATE_FILE_MS ${JSON.stringify(ms)}`,
    'Failing test files (unlisted failures):',
    ...FAILED.map(f => `  FAIL ${f} (1 unlisted / 2 cases, 5003ms) — took 29.1 ms`),
    '##[error]Process completed with exit code 1.',
  ]
    .map(m => `${JOB}\t${STEP}\t${TS} ${m}`)
    .join('\n')
}

const typecheckLog = `static-and-typecheck\tTypecheck (incremental)\t${TS} src/x.ts(1,1): error TS2322`

function jobs(kind: 'test' | 'typecheck') {
  const job =
    kind === 'test'
      ? { name: JOB, conclusion: 'failure', steps: [{ name: STEP, conclusion: 'failure' }] }
      : {
          name: 'static-and-typecheck',
          conclusion: 'failure',
          steps: [{ name: 'Typecheck (incremental)', conclusion: 'failure' }],
        }
  const aggregator = {
    name: 'verify',
    conclusion: 'failure',
    steps: [
      { name: 'Require every verification job and matrix shard to succeed', conclusion: 'failure' },
    ],
  }
  return JSON.stringify({ jobs: [job, aggregator] })
}

/** The worker re-run's `run-fast-tests.sh --json` report: a green pass in another Node, or a reproduction. */
function workerReport(mode: 'mismatch' | 'reproduce') {
  const files = FAILED.map(file => ({
    file,
    tests: 2,
    pass: mode === 'reproduce' ? 1 : 2,
    ok: mode !== 'reproduce',
  }))
  const failedFiles = mode === 'reproduce' ? FAILED.map(file => ({ file })) : []
  const ok = mode !== 'reproduce'
  return JSON.stringify({ ok, toolchain: attested(WORKER_TOOLCHAIN), files, failedFiles })
}

/** One spawned ci-auto-heal tick in a sandbox repo whose run head is its HEAD (state + lock in a temp state dir). */
function tick(
  argv: string[],
  opts: {
    jobs: 'test' | 'typecheck'
    log: string
    worker?: 'mismatch' | 'reproduce'
    priorLock?: boolean
  },
) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-test-only-'))
  tmpRoots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(join(root, 'tests'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [] }),
  )
  for (const f of FAILED) writeFileSync(join(root, f), '')
  const calls = join(dir, 'calls.log')
  const exit = opts.worker === 'reproduce' ? 1 : 0
  writeFileSync(
    join(root, 'scripts', 'run-fast-tests.sh'),
    `echo "gate $*" >> '${calls}'\nprintf '%s' '${workerReport(opts.worker ?? 'mismatch')}'\nexit ${exit}\n`,
  )
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'run head')
  const head = git('rev-parse', 'HEAD')
  const run = {
    databaseId: 49718340357,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-15T00:00:00Z',
    url: '',
    attempt: 1,
  }
  const replies = { list: JSON.stringify([run]), jobs: jobs(opts.jobs), '--log-failed': opts.log }
  const gh = join(dir, 'fake-gh')
  writeFileSync(
    gh,
    [
      `#!${process.execPath}`,
      `const replies = ${JSON.stringify(replies)}`,
      "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
      'process.stdout.write(replies[key])',
    ].join('\n'),
    { mode: 0o755 },
  )
  const state = join(dir, 'state')
  const lockFile = join(state, 'main-red.lock')
  if (opts.priorLock) {
    mkdirSync(state, { recursive: true }) // merge-stream's ci_check lock, stamped for this run before classification
    writeFileSync(
      lockFile,
      `locked_at=x\nbase=main\nsha=${head}\nreason=CI verify.yml run #49718340357 failed\nsource=ci_check\n`,
    )
  }
  const env = {
    ...process.env,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: gh,
  }
  const r = spawnSync(process.execPath, [HEAL, '--root', root, ...argv, '--json'], {
    env,
    encoding: 'utf8',
    timeout: 4_000,
  })
  return {
    code: r.status,
    json: JSON.parse(r.stdout.trim().split('\n').pop()!),
    stderr: r.stderr,
    lock: existsSync(lockFile) ? readFileSync(lockFile, 'utf8') : null,
    gateRuns: existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n').length : 0,
  }
}

describe('ci-auto-heal: a test-only CI failure without a green proof locks main', () => {
  it('worker re-run unverifiable (Node mismatch): locks, FAILED, heal at critical priority', () => {
    const t = tick(['--check'], { jobs: 'test', log: shardLog() })
    assert.equal(t.code, 1, t.stderr)
    assert.equal(t.json.status, 'FAILED')
    assert.ok(t.lock, 'no evidence is never a green proof')
    assert.deepEqual(parseRedLock(t.lock).failedTests, FAILED)
    assert.doesNotMatch(t.stderr, /NO_LOCK/)
    const heal = tick(['--heal', '--dry-run'], { jobs: 'test', log: shardLog() })
    assert.equal(heal.json.status, 'HEAL_OPUS')
    const dispatch: string[] = heal.json.plan.dispatch
    assert.equal(dispatch[dispatch.indexOf('--merge-priority') + 1], 'critical')
  })

  it('an unverifiable re-run never retires a CI lock already stamped for the run', () => {
    const t = tick(['--check'], { jobs: 'test', log: shardLog(), priorLock: true })
    assert.equal(t.code, 1, t.stderr)
    assert.equal(t.json.status, 'FAILED')
    assert.ok(t.lock?.includes('source=ci_check'), 'the existing main-red lock stays')
  })

  it('worker re-run at the run head reproduces: locks, failed_tests lists exactly the 4 FAIL files', () => {
    const t = tick(['--check'], { jobs: 'test', log: shardLog(), worker: 'reproduce' })
    assert.equal(t.code, 1)
    assert.equal(t.json.status, 'FAILED')
    assert.ok(t.lock, 'a reproduced failure locks main')
    assert.deepEqual(parseRedLock(t.lock).failedTests, FAILED)
    assert.doesNotMatch(t.lock, /diagnostics_error/)
  })

  it('a static-and-typecheck failure locks without any worker re-run', () => {
    const t = tick(['--check'], { jobs: 'typecheck', log: typecheckLog })
    assert.equal(t.json.status, 'FAILED')
    assert.ok(t.lock)
    assert.equal(t.gateRuns, 0)
  })
})

describe('ciLockVerdict: only a proven green skips the lock', () => {
  const testJobs = jobs('test')
  for (const verdict of ['inconclusive', 'unverifiable', 'unplaced', null] as const)
    it(`a test-only failure with verdict ${verdict ?? 'null (no re-run)'} locks`, () => {
      const v = ciLockVerdict({ jobsJson: JSON.parse(testJobs), logText: shardLog(), verdict })
      assert.equal(v.kind, 'lock')
      assert.equal(v.status, 'RED')
    })
  for (const verdict of ['local_fail', 'reproduced'] as const)
    it(`a ${verdict} re-run locks`, () => {
      const v = ciLockVerdict({ jobsJson: JSON.parse(testJobs), logText: shardLog(), verdict })
      assert.equal(v.kind, 'lock')
    })
  for (const verdict of ['ci_only', 'local_green'] as const)
    it(`a ${verdict} re-run is the only no-lock verdict`, () => {
      const v = ciLockVerdict({ jobsJson: JSON.parse(testJobs), logText: shardLog(), verdict })
      assert.equal(v.kind, 'no_lock_green')
      assert.deepEqual(v.kind === 'no_lock_green' && v.files, FAILED)
    })
})

describe('failedTestsFromLog reads only the runner FAIL verdicts', () => {
  it('GATE_FILE_MS keys are never failed tests; the 4 FAIL lines match the summary count', () => {
    assert.deepEqual(failedTestsFromLog(shardLog()), { failedTests: FAILED, error: '' })
  })

  it('a FAIL-line count that disagrees with the run-fast-tests summary is reported, never silent', () => {
    const short = shardLog()
      .split('\n')
      .filter(l => !l.includes('FAIL tests/d.test.ts'))
      .join('\n')
    const parsed = failedTestsFromLog(short)
    assert.deepEqual(parsed.failedTests, FAILED.slice(0, 3))
    assert.equal(parsed.error, `failed_tests_miscounted: ${JOB} named 3 of 4`)
  })

  it('FLAKE_RETRY_FAIL and pool-node verdicts count once per file; a scoped run has no summary to check', () => {
    const log = [
      'Fast-test summary (9s): 0/2 files passed, 2 failed (0/2 cases passed)',
      '  FAIL tests/a.test.ts (1 unlisted / 1 cases, 9ms) — x',
      'FLAKE_RETRY_FAIL: tests/a.test.ts — failed again in isolation (hard FAIL)',
      '  FAIL [remote-1] tests/b.test.ts (1 unlisted / 1 cases, 9ms) — y',
    ].join('\n')
    assert.deepEqual(failedTestsFromLog(log), {
      failedTests: ['tests/a.test.ts', 'tests/b.test.ts'],
      error: '',
    })
    const scoped = 'TEST_TIMEOUT tests/c.test.ts: no verdict\nPASS tests/d.test.ts:'
    assert.deepEqual(failedTestsFromLog(scoped), { failedTests: ['tests/c.test.ts'], error: '' })
  })
})
