// @isolated: CI-shard runner subprocesses and ledger drift-gate subprocess fixtures
/**
 * CI sharding and ledger provenance tooling suite.
 *
 * Consolidates former per-ticket r3 gate tooling files (fast-test shard layout, ledger provenance/drift guards).
 * Each former file lives in its own `describe` block. Siblings split out to keep every file well under the
 * fast-runner per-file wall budget under gate load: gated-matrix credential isolation lives in
 * `tests/benchmark-matrix-credential-isolation.test.ts`, and tmpfs-safe TMPDIR defaults for the merge and
 * fast-test runners live in `tests/runner-tmpdir-defaults.test.ts`.
 */

import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  appendLedgerRow,
  appendPerRunLedgerRow,
  computeEffectiveConfig,
  DEFAULT_PER_RUN_LEDGER_DIR,
  LEDGER_SCHEMA_VERSION,
  perRunLedgerPath,
  promoteLedgerRows,
  readLedgerRows,
  resolveDefaultPerRunLedgerDir,
  resolveGitState,
  validateLedgerRow,
  verifyGitShaProvenance,
} from '../scripts/bench-ledger.ts'
import type { LedgerRow } from '../scripts/bench-ledger.ts'
import { buildHermeticTestEnv, prepareHermeticTestDir } from '../scripts/runtime-profile.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withEnv } from './helpers/with-env.ts'

/**
 * Hermetic env for a runner nested inside this test (`buildHermeticTestEnv` over a per-call sandbox): its own
 * `KOVO_CACHE_DIR`, so its children never queue on the host-wide `test-slots` pool that every concurrent gate on a
 * busy host shares; `KOVO_FAST_TEST_TIMINGS=0`, so it neither reads nor appends host timing history;
 * `KOVO_NODE_COMPILE_CACHE=0`, so it never synchronously prunes the shared host compile cache (seconds on a busy host);
 * and `KOVO_GATE_FULL=1`, so the full-inventory execution-tier plan never depends on `git diff main...HEAD`.
 */
function nestedRunnerEnv(t: Pick<TestContext, 'after'>): NodeJS.ProcessEnv {
  const sandbox = prepareHermeticTestDir(tmpdir(), 'r3-runner-')
  t.after(() => rmSync(sandbox, { recursive: true, force: true }))
  return buildHermeticTestEnv(sandbox, {
    extraEnv: { KOVO_FAST_TEST_TIMINGS: '0', KOVO_NODE_COMPILE_CACHE: '0', KOVO_GATE_FULL: '1' },
  })
}

// Consolidated from tests/r3-01-ci-sharding.test.ts.
// Every case is a read-only --check-only run or owns its temp tests dir, so the cases overlap.
describe('CI fast-test sharding and verify.yml shard layout', { concurrency: true }, () => {
  /**
   * R3-01 CI parallelization & sharding tests:
   *  1. `scripts/run-fast-tests.sh --shard 1/6 .. 6/6` forms an exact disjoint union of all fast
   *     test files (0 missing, 0 duplicates, balanced counts).
   *  2. Playwright/UI suites (`tests/ux-*.test.ts`, `tests/fix-*.test.ts`) are spread evenly
   *     across all 6 shards (max difference <= 1).
   *  3. Invalid `--shard` specs (`0/6`, `7/6`, `abc`, `1/0`, `-1/6`, `01/6`) fail fast with
   *     non-zero exit.
   *  4. Execution & stale-quarantine detection are scoped to the shard's files while orphan
   *     check and `maxQuarantinedCases` cap still validate the full repo inventory.
   *  5. `.github/workflows/verify.yml` is valid YAML, parallelizes across 5 jobs + `verify`
   *     aggregator, covers all 4 backend fast-test shards (Plan K CI speedup; the full layout is
   *     pinned by tests/ci-verify-workflow.test.ts), and preserves every mandatory check.
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const RUN_FAST_TESTS_SH = join(REPO_ROOT, 'scripts/run-fast-tests.sh')
  const VERIFY_YML = join(REPO_ROOT, '.github/workflows/verify.yml')

  function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  type FastRunnerResult = { status: number; stdout: string; stderr: string; parsed: Record<string, unknown> | null }

  /**
   * Runs `run-fast-tests.sh` asynchronously so independent runner invocations overlap: running them concurrently
   * keeps this file's wall time bounded on a contended gate host (each run is a full bash + node process).
   * Each run's process group is torn down after the test even if an assertion fails first.
   */
  function runFastRunnerAsync(t: TestContext, args: string[]): Promise<FastRunnerResult> {
    const env = nestedRunnerEnv(t)
    return new Promise((resolveRun, rejectRun) => {
      const runnerArgs = [RUN_FAST_TESTS_SH, '--suites-only', '--json', '--jobs', '2', ...args]
      const { child } = spawnDisposable(t, 'bash', runnerArgs, {
        cwd: REPO_ROOT,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 60_000,
      })
      let stdout = ''
      let stderr = ''
      child.stdout!.setEncoding('utf8').on('data', (chunk: string) => { stdout += chunk })
      child.stderr!.setEncoding('utf8').on('data', (chunk: string) => { stderr += chunk })
      child.on('error', rejectRun)
      child.on('close', (code) => {
        let parsed: Record<string, unknown> | null = null
        try {
          parsed = JSON.parse(stdout)
        } catch {
          parsed = null
        }
        resolveRun({ status: code ?? 1, stdout, stderr, parsed })
      })
    })
  }

  test('R3-01: --shard 1/6..6/6 forms an exact disjoint union and spreads ux-/fix- UI suites evenly', async (t) => {
    const N = 6
    const checkOnly = ['--check-only', '--quarantine', 'tests/QUARANTINE.json']
    // Full inventory, all N shards, and a repeated shard 1/N run concurrently (all read-only --check-only).
    const [full, repeat, ...shardRuns] = await Promise.all([
      runFastRunnerAsync(t, checkOnly),
      runFastRunnerAsync(t, [...checkOnly, '--shard', `1/${N}`]),
      ...Array.from({ length: N }, (_, i) => runFastRunnerAsync(t, [...checkOnly, '--shard', `${i + 1}/${N}`])),
    ])
    assert.equal(full.status, 0, `full --check-only failed: ${full.stdout} ${full.stderr}`)
    assert.equal(full.parsed?.ok, true)
    const expectedFastCount = Number(full.parsed?.fast)
    assert.ok(expectedFastCount > 50, `expected >50 fast files, got ${expectedFastCount}`)

    const shardFileLists: string[][] = []
    for (let k = 1; k <= N; k += 1) {
      const res = shardRuns[k - 1]!
      assert.equal(res.status, 0, `shard ${k}/${N} --check-only failed: ${res.stdout} ${res.stderr}`)
      assert.equal(res.parsed?.ok, true)
      assert.equal(res.parsed?.shard, `${k}/${N}`)
      assert.equal(res.parsed?.fast, expectedFastCount)
      const files = (res.parsed?.shardFiles as string[]) ?? []
      assert.equal(res.parsed?.shardFast, files.length)
      shardFileLists.push(files)
    }

    // Exact disjoint union: 0 duplicates, 0 dropped.
    const seen = new Set<string>()
    const duplicates: string[] = []
    for (const list of shardFileLists) {
      for (const f of list) {
        if (seen.has(f)) duplicates.push(f)
        seen.add(f)
      }
    }
    assert.deepEqual(duplicates, [], `duplicate files across shards: ${duplicates.join(', ')}`)
    assert.equal(seen.size, expectedFastCount, `union size ${seen.size} != total fast count ${expectedFastCount}`)

    // Total file counts balanced (max - min <= 1).
    const totals = shardFileLists.map(l => l.length)
    assert.ok(
      Math.max(...totals) - Math.min(...totals) <= 1,
      `unbalanced shard sizes: ${totals.join(', ')}`,
    )

    // Playwright/UI suites (tests/ux-*.test.ts and tests/fix-*.test.ts) spread evenly (max - min <= 1).
    const uiRe = /^tests\/(?:ux|fix)-[^/]+\.test\.ts$/
    const uiCounts = shardFileLists.map(l => l.filter(f => uiRe.test(f)).length)
    const totalUi = uiCounts.reduce((a, b) => a + b, 0)
    assert.ok(totalUi >= 20, `expected >=20 ux-/fix- files, got ${totalUi}`)
    assert.ok(
      Math.max(...uiCounts) - Math.min(...uiCounts) <= 1,
      `uneven ux-/fix- distribution across shards: ${uiCounts.join(', ')}`,
    )

    // Determinism: shard 1/6 returns identical file list on repeated calls.
    assert.equal(repeat.status, 0, `repeat shard 1/${N} --check-only failed: ${repeat.stdout} ${repeat.stderr}`)
    assert.deepEqual(repeat.parsed?.shardFiles, shardFileLists[0])
  })

  test('R3-01: invalid --shard specs fail fast with non-zero exit', async (t) => {
    const bads = ['0/6', '7/6', 'abc', '1/0', '-1/6', '01/6', '2/', '/6', '1/2/3']
    const results = await Promise.all(bads.map(bad => runFastRunnerAsync(t, ['--check-only', '--shard', bad])))
    for (const [i, bad] of bads.entries()) {
      const res = results[i]!
      assert.notEqual(res.status, 0, `expected non-zero exit for --shard ${bad}`)
      assert.match(res.stderr, /invalid --shard/i, `expected error diagnostic for --shard ${bad}`)
    }
  })

  test('R3-01: sharded execution scopes stale-quarantine checks to own shard while keeping global orphan/cap validation', async (t) => {
    const dir = makeTempDir(t, 'r301-shard-exec-')
    const testsDir = join(dir, 'tests')
    mkdirSync(testsDir, { recursive: true })
    // AUTO-QUARANTINE: b: only pure tooling suites may be quarantined, so the ux-* suites exercise a scripts/ tool and
    // the root carries the policy facts (docs + kernel manifest) the pure-tooling classifier reads.
    for (const sub of ['scripts', '.agents/rules']) mkdirSync(join(dir, sub), { recursive: true })
    writeFileSync(join(dir, 'AGENTS.md'), '# agents\n')
    writeFileSync(join(dir, '.agents/rules/r3-05-kernel-review.md'), '# r3-05\n')
    writeFileSync(join(dir, 'scripts/kernel-manifest.json'), '{"files":[]}\n')
    writeFileSync(join(dir, 'scripts/tool.mts'), 'export const tool = 1\n')

    // Create 4 files: 2 ux-* (indices 0, 1 -> shard 1, shard 2) and 2 regular (indices 2, 3 -> shard 1, shard 2).
    writeFileSync(join(testsDir, 'ux-alpha.test.ts'), [
      "import assert from 'node:assert/strict'",
      "import { tool } from '../scripts/tool.mts'",
      "import { test } from 'node:test'",
      "test('ux alpha pass', () => { assert.equal(tool, 1) })",
      "test('ux alpha known fail', () => { assert.equal(1, 2) })",
    ].join('\n') + '\n')

    writeFileSync(join(testsDir, 'ux-beta.test.ts'), [
      "import assert from 'node:assert/strict'",
      "import { tool } from '../scripts/tool.mts'",
      "import { test } from 'node:test'",
      "test('ux beta pass', () => { assert.equal(tool, 1) })",
      "test('ux beta known fail', () => { assert.equal(1, 2) })",
    ].join('\n') + '\n')

    writeFileSync(join(testsDir, 'unit-a.test.ts'), [
      "import assert from 'node:assert/strict'",
      "import { test } from 'node:test'",
      "test('unit a pass', () => { assert.ok(true) })",
    ].join('\n') + '\n')

    writeFileSync(join(testsDir, 'unit-b.test.ts'), [
      "import assert from 'node:assert/strict'",
      "import { test } from 'node:test'",
      "test('unit b pass', () => { assert.ok(true) })",
    ].join('\n') + '\n')

    const qPath = join(dir, 'QUARANTINE.json')
    writeFileSync(qPath, JSON.stringify({
      version: 2,
      maxQuarantinedCases: 2,
      entries: [
        {
          file: 'tests/ux-alpha.test.ts',
          testName: 'ux alpha known fail',
          ownerStream: 'team-ux',
          reason: 'known shard 1 failure',
          expires: '2026-12-26',
        },
        {
          file: 'tests/ux-beta.test.ts',
          testName: 'ux beta known fail',
          ownerStream: 'team-ux',
          reason: 'known shard 2 failure',
          expires: '2026-12-26',
        },
      ],
    }, null, 2))

    // The orphan probe runs on an identical copy of the fixture (plus one nested orphan) so it never leaks into
    // the shard runs; the over-cap probe only reads its own quarantine file. All four runs execute concurrently.
    const orphanRoot = makeTempDir(t, 'r301-shard-orphan-')
    cpSync(dir, orphanRoot, { recursive: true })
    const orphanTestsDir = join(orphanRoot, 'tests')
    const nestedDir = join(orphanTestsDir, 'nested')
    mkdirSync(nestedDir, { recursive: true })
    writeFileSync(join(nestedDir, 'orphan.test.ts'), 'export {}\n')
    const overCapQ = join(dir, 'QUARANTINE.overcap.json')
    writeFileSync(overCapQ, JSON.stringify({
      version: 2,
      maxQuarantinedCases: 1,
      entries: [
        {
          file: 'tests/ux-alpha.test.ts',
          testName: 'ux alpha known fail',
          ownerStream: 'team-ux',
          reason: 'known',
          expires: '2026-12-26',
        },
        {
          file: 'tests/ux-beta.test.ts',
          testName: 'ux beta known fail',
          ownerStream: 'team-ux',
          reason: 'known',
          expires: '2026-12-26',
        },
      ],
    }, null, 2))

    // Shard 1/2 runs ux-alpha + unit-a; ux-beta's quarantine entry must NOT trigger false stale/missing errors.
    // Shard 2/2 runs ux-beta + unit-b; both shard runs are independent and execute concurrently.
    const orphanQ = join(orphanRoot, 'QUARANTINE.json')
    const [s1, s2, orphanRes, capRes] = await Promise.all([
      runFastRunnerAsync(t, ['--tests-dir', testsDir, '--quarantine', qPath, '--now', '2026-11-26', '--shard', '1/2']),
      runFastRunnerAsync(t, ['--tests-dir', testsDir, '--quarantine', qPath, '--now', '2026-11-26', '--shard', '2/2']),
      runFastRunnerAsync(t, [
        '--check-only', '--tests-dir', orphanTestsDir, '--quarantine', orphanQ, '--now', '2026-11-26', '--shard', '1/2',
      ]),
      runFastRunnerAsync(t, [
        '--check-only', '--tests-dir', testsDir, '--quarantine', overCapQ, '--now', '2026-11-26', '--shard', '1/2',
      ]),
    ])
    assert.equal(s1.status, 0, `shard 1/2 should PASS: ${s1.stdout} ${s1.stderr}`)
    assert.equal(s1.parsed?.ok, true)
    assert.equal(s1.parsed?.fast, 2)
    assert.equal(s1.parsed?.totalQuarantinedFail, 1)
    assert.deepEqual(s1.parsed?.staleEntries, [])

    // Shard 2/2 passes cleanly too.
    assert.equal(s2.status, 0, `shard 2/2 should PASS: ${s2.stdout} ${s2.stderr}`)
    assert.equal(s2.parsed?.ok, true)
    assert.equal(s2.parsed?.fast, 2)
    assert.equal(s2.parsed?.totalQuarantinedFail, 1)
    assert.deepEqual(s2.parsed?.staleEntries, [])

    // Global validation still catches an orphan nested test even when running shard 1/2.
    assert.notEqual(orphanRes.status, 0, 'sharded mode must still fail on orphan nested test')
    const orphanErrors = (orphanRes.parsed?.errors as string[]) ?? []
    assert.ok(orphanErrors.some(e => /orphan/i.test(e)), `expected orphan error: ${orphanErrors.join('; ')}`)

    // Global validation still enforces maxQuarantinedCases across all entries even in shard 1/2.
    assert.notEqual(capRes.status, 0, 'sharded mode must still enforce full maxQuarantinedCases cap')
    const capErrors = (capRes.parsed?.errors as string[]) ?? []
    assert.ok(capErrors.some(e => /quarantine cap exceeded/i.test(e)), `expected cap error: ${capErrors.join('; ')}`)
  })

  test('R3-01: .github/workflows/verify.yml is valid YAML, 5-way fast-test sharded, parallelized, and preserves every mandatory check', () => {
    const raw = readFileSync(VERIFY_YML, 'utf8')

    // Validate YAML syntax and parse structure using PyYAML.
    const py = spawnSync(
      'python3',
      ['-c', 'import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))'],
      { input: raw, encoding: 'utf8' },
    )
    assert.equal(py.status, 0, `verify.yml is not valid YAML: ${py.stderr}`)
    const doc = JSON.parse(py.stdout) as {
      concurrency?: { group?: string; 'cancel-in-progress'?: unknown }
      jobs?: Record<string, {
        needs?: string[] | string
        if?: string
        strategy?: { 'fail-fast'?: boolean; matrix?: { shard?: number[] } }
        steps?: Array<{ run?: string; uses?: string; with?: Record<string, unknown> }>
      }>
    }

    assert.ok(doc.jobs, 'verify.yml must define jobs')
    const expectedJobs = ['static-and-typecheck', 'fast-tests', 'e2e-ui', 'boundaries', 'docker-smoke', 'verify']
    for (const jobName of expectedJobs) {
      assert.ok(doc.jobs[jobName], `verify.yml missing required job '${jobName}'`)
    }

    // Matrix sharding invariants on fast-tests.
    const fastJob = doc.jobs['fast-tests']!
    assert.equal(fastJob.strategy?.['fail-fast'], false, 'fast-tests strategy.fail-fast must be false')
    assert.deepEqual(fastJob.strategy?.matrix?.shard, [1, 2, 3, 4, 5], 'fast-tests must run shards [1, 2, 3, 4, 5]')

    // Aggregator job preserves `verify` name and waits on every parallel job.
    const verifyJob = doc.jobs.verify!
    const needs = Array.isArray(verifyJob.needs) ? verifyJob.needs : [verifyJob.needs]
    for (const reqJob of ['static-and-typecheck', 'fast-tests', 'e2e-ui', 'boundaries', 'docker-smoke']) {
      assert.ok(needs.includes(reqJob), `verify aggregator job must need '${reqJob}'`)
    }
    assert.equal(verifyJob.if, 'always()', 'verify aggregator must use if: always() and fail if any needed job is not success')

    // Preserve every mandatory check in verify.yml.
    const mandatorySubstrings = [
      'node scripts/check-v8-contamination.ts',
      'node scripts/check-fixture-contamination.ts',
      'node scripts/check-unwired.ts',
      'node scripts/check-contract-change.ts --base',
      'NODE_OPTIONS: "--max-old-space-size=6144"',
      '--extendedDiagnostics',
      'node scripts/check-tsc-budget.ts',
      'bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json --jobs 2 --shard ${{ matrix.shard }}/5',
      'worker:build',
      'kovo-worker:v4',
      'bash scripts/docker-smoke.sh',
      'npm run test:boundaries',
      'run: npm run build',
      'bash scripts/run-fast-tests.sh --suites-only --ui-only --quarantine tests/QUARANTINE.json',
      '~/.cache/ms-playwright',
      'npx playwright install-deps chromium',
      'kernel.apparmor_restrict_unprivileged_userns=0',
    ]
    for (const snippet of mandatorySubstrings) {
      assert.ok(raw.includes(snippet), `verify.yml missing mandatory check: ${snippet}`)
    }
  })
})

// Consolidated from tests/r3-02-ledger-guard.test.ts.
describe('ledger provenance, isolation, drift gate, and worker source hash', () => {
  /**
   * R3-02 Stream A: Ledger Provenance Integrity, Hermetic Ledger Isolation & Drift Gate,
   * Real Floor Baseline Guard, and Deterministic Worker Source Hash Build.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const HEAD_SHA = resolveGitState(REPO_ROOT).gitSha
  const WORKER_HASH = execFileSync('git', ['rev-parse', '--verify', 'HEAD:worker'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  }).trim()

  function makeTmpDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function makeValidRow(overrides: Partial<LedgerRow> = {}): LedgerRow {
    return {
      schemaVersion: LEDGER_SCHEMA_VERSION,
      recordedAt: '2026-11-26T00:00:00.000Z',
      suite: 'realistic-bench',
      gitSha: HEAD_SHA,
      dirty: false,
      benchmarkVersion: 'a'.repeat(64),
      effectiveConfigHash: 'b'.repeat(64),
      app: 'acme-saas',
      split: 'held-out',
      mode: 'grey-box',
      llm: 'deterministic-no-llm',
      seed: 1_000_101,
      repeat: 1,
      certifying: true,
      reportable: true,
      status: 'VALID',
      targets: 22,
      confirmed: 14,
      recall: 14 / 22,
      rawPrecision: 1,
      strictPrecision: 1,
      precision: 1,
      decoyFalsePositives: 0,
      unmatchedFalsePositives: 0,
      validUnplantedCount: 0,
      costUsd: 0,
      durationMs: 12_000,
      ...overrides,
    }
  }

  function initTempGitRepo(dir: string): { rootSha: string; mainSha: string; sideSha: string } {
    const git = (args: string[]) =>
      execFileSync('git', args, {
        cwd: dir,
        encoding: 'utf8',
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: 'Kovo Test',
          GIT_AUTHOR_EMAIL: 'test@kovo.local',
          GIT_COMMITTER_NAME: 'Kovo Test',
          GIT_COMMITTER_EMAIL: 'test@kovo.local',
        },
      }).trim()

    git(['init', '-b', 'main'])
    writeFileSync(join(dir, 'README.md'), 'root\n')
    git(['add', 'README.md'])
    git(['commit', '-m', 'root'])
    const rootSha = git(['rev-parse', '--short=12', 'HEAD'])

    git(['checkout', '-b', 'side'])
    writeFileSync(join(dir, 'side.txt'), 'side\n')
    git(['add', 'side.txt'])
    git(['commit', '-m', 'side commit'])
    const sideSha = git(['rev-parse', '--short=12', 'HEAD'])

    git(['checkout', 'main'])
    writeFileSync(join(dir, 'main.txt'), 'main\n')
    git(['add', 'main.txt'])
    git(['commit', '-m', 'main commit'])
    const mainSha = git(['rev-parse', '--short=12', 'HEAD'])

    return { rootSha, mainSha, sideSha }
  }

  // ============================================================================
  // 1. Ledger Provenance Integrity (`validateLedgerRow` & `promoteLedgerRows`)
  // ============================================================================

  describe('R3-02 Step 1: validateLedgerRow & promoteLedgerRows provenance enforcement', () => {
    test('accepts real HEAD and ancestor commits, rejects fake SHAs and non-ancestor branch commits', (t) => {
      const repoDir = makeTmpDir(t, 'r302-git-')
      const { rootSha, mainSha, sideSha } = initTempGitRepo(repoDir)

      // Real HEAD & ancestor commit succeed
      assert.doesNotThrow(() => verifyGitShaProvenance(mainSha, repoDir))
      assert.doesNotThrow(() => verifyGitShaProvenance(rootSha, repoDir))
      assert.doesNotThrow(() => validateLedgerRow(makeValidRow({ gitSha: mainSha }), { repoRoot: repoDir }))
      assert.doesNotThrow(() => validateLedgerRow(makeValidRow({ gitSha: rootSha }), { repoRoot: repoDir }))

      // Fake hex SHAs rejected
      for (const fake of ['abc123def456', 'deadbeef1234', '000000000000']) {
        assert.throws(
          () => validateLedgerRow(makeValidRow({ gitSha: fake }), { repoRoot: repoDir }),
          /does not resolve to a commit in git/,
          `fake SHA '${fake}' must be rejected`,
        )
      }

      // Null / empty / non-hex SHAs rejected
      for (const bad of ['', '   ', 'unknown', 'sha-base', null as unknown as string]) {
        assert.throws(
          () => validateLedgerRow(makeValidRow({ gitSha: bad }), { repoRoot: repoDir }),
          /gitSha/,
          `invalid SHA '${String(bad)}' must be rejected`,
        )
      }

      // Real commit on a side branch that is NOT an ancestor of HEAD is rejected
      assert.throws(
        () => validateLedgerRow(makeValidRow({ gitSha: sideSha }), { repoRoot: repoDir }),
        /not an ancestor of HEAD/,
      )

      // Pure unit-test opt-out skipGitCheck bypasses git ancestry only when explicitly requested
      assert.doesNotThrow(() =>
        validateLedgerRow(makeValidRow({ gitSha: 'abc123def456' }), { repoRoot: repoDir, skipGitCheck: true }),
      )
    })

    test('rejects certifying=true && dirty=true and unknown workerSourceHash on certifying Docker rows', (t) => {
      const repoDir = makeTmpDir(t, 'r302-dirty-')
      const { mainSha } = initTempGitRepo(repoDir)

      // certifying=true && dirty=true is ALWAYS rejected (even with skipGitCheck: true)
      assert.throws(
        () => validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: true, dirty: true }), { repoRoot: repoDir }),
        /certifying=true while dirty=true/,
      )
      assert.throws(
        () =>
          validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: true, dirty: true }), {
            repoRoot: repoDir,
            skipGitCheck: true,
          }),
        /certifying=true while dirty=true/,
      )

      // Non-certifying dirty dev run is permitted with a real ancestor commit
      assert.doesNotThrow(() =>
        validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: false, dirty: true }), { repoRoot: repoDir }),
      )

      // Certifying rows refuse workerSourceHash === 'unknown' (top-level, effectiveConfig, or alias)
      assert.throws(
        () =>
          validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: true, workerSourceHash: 'unknown' }), {
            repoRoot: repoDir,
          }),
        /workerSourceHash/,
      )
      const { effectiveConfig } = computeEffectiveConfig({
        verifierBackend: 'docker',
        workerImageId: 'sha256:1234567890abcdef',
        workerSourceHash: 'unknown',
      })
      assert.throws(
        () =>
          validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: true, effectiveConfig }), {
            repoRoot: repoDir,
          }),
        /workerSourceHash/,
      )
      assert.throws(
        () =>
          validateLedgerRow(
            {
              ...makeValidRow({ gitSha: mainSha, certifying: true }),
              workerImageSourceHash: 'unknown',
            } as LedgerRow,
            { repoRoot: repoDir },
          ),
        /workerSourceHash/,
      )

      // Certifying Docker row missing workerSourceHash altogether is also refused
      const dockerMissingHash = computeEffectiveConfig({
        verifierBackend: 'docker',
        workerImageId: 'sha256:1234567890abcdef',
      }).effectiveConfig
      assert.throws(
        () =>
          validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: true, effectiveConfig: dockerMissingHash }), {
            repoRoot: repoDir,
          }),
        /workerSourceHash/,
      )

      // Certifying Docker row with valid deterministic workerSourceHash succeeds
      const dockerValidHash = computeEffectiveConfig({
        verifierBackend: 'docker',
        workerImageId: 'sha256:1234567890abcdef',
        workerSourceHash: WORKER_HASH,
      }).effectiveConfig
      assert.doesNotThrow(() =>
        validateLedgerRow(
          makeValidRow({
            gitSha: mainSha,
            certifying: true,
            workerImageId: 'sha256:1234567890abcdef',
            workerSourceHash: WORKER_HASH,
            effectiveConfig: dockerValidHash,
          }),
          { repoRoot: repoDir },
        ),
      )
    })

    test('promoteLedgerRows rejects fake-SHA, non-ancestor, certifying+dirty, and unknown-hash rows while promoting clean HEAD rows', (t) => {
      const repoDir = makeTmpDir(t, 'r302-promote-')
      const { mainSha, sideSha } = initTempGitRepo(repoDir)
      const targetLedger = join(repoDir, 'committed.jsonl')

      // 1. Fake SHA file refused on promote
      const fakeFile = join(repoDir, 'fake.jsonl')
      writeFileSync(fakeFile, `${JSON.stringify(makeValidRow({ gitSha: 'abc123def456' }))}\n`)
      assert.throws(
        () => promoteLedgerRows(fakeFile, { targetLedgerPath: targetLedger, repoRoot: repoDir }),
        /does not resolve to a commit in git/,
      )

      // 2. Non-ancestor SHA refused on promote
      const sideFile = join(repoDir, 'side.jsonl')
      writeFileSync(sideFile, `${JSON.stringify(makeValidRow({ gitSha: sideSha }))}\n`)
      assert.throws(
        () => promoteLedgerRows(sideFile, { targetLedgerPath: targetLedger, repoRoot: repoDir }),
        /not an ancestor of HEAD/,
      )

      // 3. certifying && dirty refused on promote
      const dirtyFile = join(repoDir, 'dirty.jsonl')
      writeFileSync(dirtyFile, `${JSON.stringify(makeValidRow({ gitSha: mainSha, certifying: true, dirty: true }))}\n`)
      assert.throws(
        () => promoteLedgerRows(dirtyFile, { targetLedgerPath: targetLedger, repoRoot: repoDir }),
        /certifying=true while dirty=true/,
      )

      // 4. Clean HEAD row promotes cleanly and idempotently
      const cleanFile = join(repoDir, 'clean.jsonl')
      appendLedgerRow(makeValidRow({ gitSha: mainSha, dirty: false, certifying: true }), cleanFile, repoDir)
      const first = promoteLedgerRows(cleanFile, { targetLedgerPath: targetLedger, repoRoot: repoDir })
      assert.equal(first.promoted, 1)
      assert.equal(readLedgerRows(targetLedger, repoDir).length, 1)

      const second = promoteLedgerRows(cleanFile, { targetLedgerPath: targetLedger, repoRoot: repoDir })
      assert.equal(second.promoted, 0)
      assert.equal(second.skippedDuplicate, 1)
    })
  })

  // ============================================================================
  // 2. Hermetic KOVO_LEDGER_ROOT Isolation & run-fast-tests.sh Drift Gate
  // ============================================================================

  describe('R3-02 Step 2: KOVO_LEDGER_ROOT isolation and run-fast-tests.sh drift gate', () => {
    test('buildHermeticTestEnv isolates KOVO_LEDGER_ROOT outside repo checkout without altering effectiveConfigHash', (t) => {
      const sandbox = prepareHermeticTestDir(tmpdir(), 'r302-herm-')
      t.after(() => rmSync(sandbox, { recursive: true, force: true }))

      const env = buildHermeticTestEnv(sandbox, {
        baseEnv: {
          PATH: process.env.PATH,
          KOVO_LEDGER_ROOT: join(REPO_ROOT, 'benchmarks/results/runs'),
        },
      })
      assert.equal(env.KOVO_LEDGER_ROOT, join(resolve(sandbox), 'ledger'))
      assert.ok(existsSync(env.KOVO_LEDGER_ROOT!), 'prepareHermeticTestDir must create KOVO_LEDGER_ROOT')
      assert.equal(env.KOVO_LEDGER_ROOT!.startsWith(REPO_ROOT), false, 'KOVO_LEDGER_ROOT must be outside repo checkout')

      // KOVO_LEDGER_ROOT is non-behavioral and must never alter effectiveConfigHash
      const cfgA = computeEffectiveConfig({ env: { KOVO_LEDGER_ROOT: '/tmp/ledger-a' } })
      const cfgB = computeEffectiveConfig({ env: { KOVO_LEDGER_ROOT: '/tmp/ledger-b' } })
      assert.equal(cfgA.effectiveConfigHash, cfgB.effectiveConfigHash)
      assert.equal('KOVO_LEDGER_ROOT' in cfgA.effectiveConfig.kovoEnv, false)

      // resolveDefaultPerRunLedgerDir & appendPerRunLedgerRow honor KOVO_LEDGER_ROOT
      assert.equal(resolveDefaultPerRunLedgerDir({}), DEFAULT_PER_RUN_LEDGER_DIR)
      assert.equal(resolveDefaultPerRunLedgerDir({ KOVO_LEDGER_ROOT: env.KOVO_LEDGER_ROOT }), env.KOVO_LEDGER_ROOT)

      const ledgerEnv = withEnv({ KOVO_LEDGER_ROOT: env.KOVO_LEDGER_ROOT })
      t.after(() => ledgerEnv[Symbol.dispose]())

      const resolvedPath = perRunLedgerPath('r302-isolated-check')
      assert.ok(resolvedPath.startsWith(env.KOVO_LEDGER_ROOT!))

      const written = appendPerRunLedgerRow(makeValidRow(), { runId: 'r302-isolated-check' })
      assert.ok(written.path.startsWith(env.KOVO_LEDGER_ROOT!))
      assert.ok(existsSync(written.path))
      assert.equal(existsSync(join(REPO_ROOT, 'benchmarks/results/runs/r302-isolated-check.jsonl')), false)
    })

    test('run-fast-tests.sh passes when writing to KOVO_LEDGER_ROOT and fails on benchmarks/results drift', async (t) => {
      // Disposable runner roots (git repo + `scripts`/`node_modules` symlinks): the deliberate leak below lands
      // in its own benchmarks/results/, never in the shared checkout that concurrent runner subprocesses snapshot.
      // The clean and the leaking run each get their own root + tests dir, so both run concurrently.
      const makeRunnerRoot = (prefix: string) => {
        const root = makeTmpDir(t, prefix)
        for (const entry of ['scripts', 'node_modules']) symlinkSync(join(REPO_ROOT, entry), join(root, entry))
        writeFileSync(join(root, '.gitignore'), 'benchmarks/results/\n')
        execFileSync('git', ['init', '-q'], { cwd: root, stdio: 'ignore' })
        return root
      }
      const cleanTests = makeTmpDir(t, 'r302-drift-tests-')
      const leakTests = makeTmpDir(t, 'r302-drift-leak-tests-')
      const cleanRoot = makeRunnerRoot('r302-drift-root-')
      const leakRoot = makeRunnerRoot('r302-drift-leak-root-')
      const leakFile = join(leakRoot, `benchmarks/results/runs/r302-synthetic-leak-${process.pid}.jsonl`)
      const runRunner = (root: string, testsDir: string) =>
        spawnAsync(
          t,
          'bash',
          [join(root, 'scripts/run-fast-tests.sh'), '--suites-only', '--tests-dir', testsDir, '--jobs', '1', '--json'],
          { cwd: root, env: nestedRunnerEnv(t), timeout: 120_000 },
        )

      // 1. Clean test using KOVO_LEDGER_ROOT passes with zero drift
      const cleanSource = `
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

test('writes inside KOVO_LEDGER_ROOT only', () => {
  assert.ok(process.env.KOVO_LEDGER_ROOT, 'KOVO_LEDGER_ROOT must be set by run-fast-tests.sh')
  writeFileSync(join(process.env.KOVO_LEDGER_ROOT!, 'isolated.jsonl'), '{"ok":true}\\n')
})
`
      writeFileSync(join(cleanTests, 'clean-ledger.test.ts'), cleanSource)

      // 2. Rogue test leaking into benchmarks/results/runs/ (beside the same clean test) fails fast-test drift gate
      writeFileSync(join(leakTests, 'clean-ledger.test.ts'), cleanSource)
      writeFileSync(
        join(leakTests, 'leaking-ledger.test.ts'),
        `
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { test } from 'node:test'

test('rogue leak into benchmarks/results/runs', () => {
  const target = ${JSON.stringify(leakFile)}
  mkdirSync(dirname(target), { recursive: true })
  writeFileSync(target, '{"leaked":true}\\n')
})
`,
      )

      const [passRes, failRes] = await Promise.all([runRunner(cleanRoot, cleanTests), runRunner(leakRoot, leakTests)])
      assert.equal(passRes.status, 0, `expected clean run PASS: ${passRes.stderr}\n${passRes.stdout}`)
      const passJson = JSON.parse(passRes.stdout) as { ok: boolean; ledgerDrift: string[] }
      assert.equal(passJson.ok, true)
      assert.deepEqual(passJson.ledgerDrift, [])

      assert.notEqual(failRes.status, 0, 'leaking into benchmarks/results/runs/ MUST fail run-fast-tests.sh')
      const failJson = JSON.parse(failRes.stdout) as { ok: boolean; ledgerDrift: string[] }
      assert.equal(failJson.ok, false)
      assert.ok(failJson.ledgerDrift.length > 0, 'ledgerDrift must report the leaked file')
      assert.ok(
        failJson.ledgerDrift.some(entry => entry.includes('benchmarks/results/runs/')),
        `expected benchmarks/results/runs/ in ledgerDrift, got: ${JSON.stringify(failJson.ledgerDrift)}`,
      )
    })
  })

  // ============================================================================
  // 4. Deterministic Worker Source Hash (`scripts/worker-source-hash.sh` & `package.json`)
  // ============================================================================

  describe('R3-02 Step 4: worker-source-hash.sh & package.json worker:build', () => {
    test('prints deterministic 40-hex git tree hash matching HEAD:worker and is wired in package.json', (t) => {
      const res = spawnSync('bash', ['scripts/worker-source-hash.sh', '--print-hash'], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
      })
      assert.equal(res.status, 0, res.stderr)
      const printed = res.stdout.trim()
      assert.match(printed, /^[0-9a-f]{40}$/)
      assert.notEqual(printed, 'unknown')
      assert.equal(printed, WORKER_HASH)

      // Non-git fallback still prints a deterministic 40-hex non-'unknown' hash
      const nonGitRoot = makeTmpDir(t, 'r302-nongit-')
      mkdirSync(join(nonGitRoot, 'scripts'), { recursive: true })
      mkdirSync(join(nonGitRoot, 'worker'), { recursive: true })
      writeFileSync(
        join(nonGitRoot, 'scripts/worker-source-hash.sh'),
        readFileSync(join(REPO_ROOT, 'scripts/worker-source-hash.sh'), 'utf8'),
      )
      writeFileSync(join(nonGitRoot, 'worker/bridge.ts'), '// worker fixture\n')
      const fb1 = spawnSync('bash', [join(nonGitRoot, 'scripts/worker-source-hash.sh'), '--print-hash'], {
        cwd: nonGitRoot,
        encoding: 'utf8',
      })
      const fb2 = spawnSync('bash', [join(nonGitRoot, 'scripts/worker-source-hash.sh'), '--print-hash'], {
        cwd: nonGitRoot,
        encoding: 'utf8',
      })
      assert.equal(fb1.status, 0, fb1.stderr)
      assert.match(fb1.stdout.trim(), /^[0-9a-f]{40}$/)
      assert.notEqual(fb1.stdout.trim(), 'unknown')
      assert.equal(fb1.stdout.trim(), fb2.stdout.trim())

      // package.json worker:build invokes scripts/worker-source-hash.sh and preserves kovo-worker:v4
      const pkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8')) as {
        scripts: Record<string, string>
      }
      assert.ok(pkg.scripts['worker:build']?.includes('scripts/worker-source-hash.sh'))
      assert.ok(pkg.scripts['worker:build']?.includes('kovo-worker:v4'))
    })

    test('rejects unknown flags (retired --sdk-version / -t) instead of leaking them into docker build', () => {
      for (const argv of [['--sdk-version', 'x'], ['-t', 'kovo-worker:v4'], ['--no-cache']]) {
        const res = spawnSync('bash', ['scripts/worker-source-hash.sh', ...argv], {
          cwd: REPO_ROOT,
          encoding: 'utf8',
        })
        assert.equal(res.status, 2, argv.join(' '))
        assert.match(res.stderr, /unknown argument/)
      }
    })
  })
})
