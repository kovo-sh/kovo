// @isolated: spawns worker-gate.sh / merge-stream.sh in temp git worktrees; formerly path-isolated as r3-gate* and slow-seeded r3-09
/**
 * @fixes R3-09
 *
 * Gate scoping & reachability suite.
 *
 * Consolidates the former per-ticket gate-infrastructure suites: the `worker-gate.sh` /
 * `merge-stream.sh` / `run-fast-tests.sh` path-scoped fast lanes and seeded incremental `tsc` speedups,
 * and the run-scoped state / direct DB write / production-entrypoint reachability ratchets
 * (`check-run-scoped-state.ts`, `check-direct-db-writes.ts`, `check-unwired.ts`).
 * Each former file lives in its own `describe` block.
 */

import assert from 'node:assert/strict'
import { execFile, execFileSync, spawn } from 'node:child_process'
import {
  appendFileSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { cp } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { scanRunScopedState } from '../scripts/check-run-scoped-state.ts'
import { runUnwiredCheck } from '../scripts/check-unwired.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { RunOrchestrationStateStore } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { shipGateTscHelper } from './helpers/gate-tsc-fixture.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const execFileAsync = promisify(execFile)

// Consolidated from tests/r3-gate-speedups.test.ts.
describe('Gate fast lanes and seeded incremental tsc', () => {
  /**
   * Behavioral regression tests for `scripts/worker-gate.sh`, `scripts/merge-stream.sh`,
   * and `scripts/run-fast-tests.sh` speedups:
   *
   *  1. Docs-only diff: skips `tsc`, `check-unwired.ts`, and fast test suites while still
   *     running kernel review. Touching `ARCHITECTURE.md` still
   *     runs `check-unwired.ts` while skipping `tsc` and fast tests.
   *  2. Test-only diff (`tests/some-fast.test.ts` only, graph selector shipped):
   *     runs `tsc` and ONLY that touched test file (skipping unrelated suites).
   *  3. Protected paths, empty diffs, and invalid bases select the full gate.
   *  4. `KOVO_GATE_FULL=1` and `--full` (`worker-gate.sh` & `merge-stream.sh`):
   *     override fast-lane scoping and force the full gate.
   *  5. Base-keyed `tsc --incremental` cache (scripts/lib/incremental-tsc.mts, the gate's one typecheck path):
   *     produces `.kovo/tsc.tsbuildinfo` invisible to `git status --porcelain`, never publishes the host seed from
   *     worker-gate (`merge-stream.sh` promotes it to `KOVO_TSC_CACHE_FILE` on fast-forward PASS, never on
   *     `--dry-run`), seeds & rebases paths into a second worktree at a different depth, rejects a corrupt
   *     host seed with a cold run, and fails closed on a real TypeScript type error.
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

  const STATIC_CHECK_STUBS = [
    'check-agent-docs-author.mts',
    'check-v8-contamination.ts',
    'check-fixture-contamination.ts',
    'check-direct-db-writes.ts',
    'check-run-scoped-state.ts',
    'check-clones.ts',
    'check-function-growth.ts',
    'check-test-shape.ts',
    'check-security-optional.ts',
    'check-empty-catch.ts',
    'check-handle-teardown.ts',
    'check-exhaustive.ts',
    'check-kernel-purity.ts',
    'check-layer-boundaries.ts',
    'check-boundaries-fast.ts',
    'check-no-prose-regex.ts',
    'check-extension-footprint.ts',
    'check-prod-deps.ts',
    'check-contract-change.ts',
    'check-verdict-flip.ts',
    'check-fix-provenance.ts',
    'check-unwired.ts',
    'check-kernel-review.ts',
  ] as const

  interface ScopePlan {
    mode: 'full' | 'docs-only' | 'scripts-only'
    reason: string
    baseRef: string | null
    changedFiles: string[]
    runTsc: boolean
    runUnwired: boolean
    fastTestMode: 'full' | 'scoped' | 'skip'
    scopedTestFiles: string[]
  }

  function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  /**
   * Immutable fixture template, built ONCE per file and copied per test (each test still gets its
   * own private repo copy). The stub static/trailer check scripts live in a shared read-only dir and
   * are committed into the template as symlinks: `node` resolves the main module to that stable
   * realpath. The realpath is a plain `.mjs` file, so the gate's TypeScript check
   * invocations (~300 per file) load it as plain ESM with no TypeScript type-strip startup cost.
   */
  interface GateRepoTemplate {
    repo: string
    baseSha: string
  }

  let gateRepoTemplate: GateRepoTemplate | null = null
  type GitFn = (...args: string[]) => Promise<string>

  function buildGateRepoTemplate(templateRoot: string): GateRepoTemplate {
    const repo = join(templateRoot, 'repo')
    const stubDir = join(templateRoot, 'stubs')
    mkdirSync(repo, { recursive: true })
    mkdirSync(stubDir, { recursive: true })
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()

    git('init', '-b', 'main')
    git('config', 'user.email', 'gate-speedups-test@example.invalid')
    git('config', 'user.name', 'Gate Speedups Tester')

    mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
    mkdirSync(join(repo, 'src/server'), { recursive: true })
    mkdirSync(join(repo, 'tests'), { recursive: true })
    mkdirSync(join(repo, 'docs'), { recursive: true })
    mkdirSync(join(repo, '.github/workflows'), { recursive: true })
    mkdirSync(join(repo, 'build/server'), { recursive: true })
    mkdirSync(join(repo, 'build/client'), { recursive: true })
    writeFileSync(join(repo, 'build/server/server.js'), '// stub\n')

    writeFileSync(join(repo, '.gitignore'), 'node_modules\nnode_modules/\n/build/\n/.kovo/\n')
    writeFileSync(
      join(repo, 'package.json'),
      JSON.stringify({ name: 'mini-kovo-gate', private: true, type: 'module', scripts: { check: 'tsc --noEmit' } }, null, 2) + '\n',
    )
    writeFileSync(
      join(repo, 'tsconfig.json'),
      JSON.stringify(
        {
          compilerOptions: {
            target: 'ES2024',
            module: 'ESNext',
            moduleResolution: 'bundler',
            allowImportingTsExtensions: true,
            verbatimModuleSyntax: true,
            lib: ['ES2024'],
            // Minimal ambient `node:*` declarations (src/node-ambient.d.ts below) instead of the full
            // @types/node graph: every gate run's tsc (~11 per file) stays ~0.4s CPU instead of ~1.2s,
            // while still exercising the same seeded incremental tsc + TS diagnostics behavior.
            types: [],
            strict: true,
            skipLibCheck: true,
            noEmit: true,
          },
          include: ['src', 'tests'],
        },
        null,
        2,
      ) + '\n',
    )

    // Copy real gate scripts & test runner helpers under test.
    for (const rel of [
      'scripts/worker-gate.sh',
      'scripts/merge-stream.sh',
      'scripts/lib/kovo-dispatch-merge-lock.mjs',
      'scripts/lib/file-lock.mts', // kovo-dispatch-merge-lock.mjs ENOENT-safe owner reads
      'scripts/lib/merge-early-layer1.sh',
      'scripts/lib/merge-rc-verdict.sh',
      'scripts/lib/merge-stream-sweep.sh', // sourced by merge-stream.sh (scoped-gate sweep mark)
      'scripts/lib/merge-infra-verdict.mts',
      'scripts/lib/tsc-seed.mts',
      'scripts/lib/link-worktree-deps.mts',
      'scripts/run-fast-tests.sh',
      // run-fast-tests.sh startup selects (prefer-mise-node.sh) then asserts the mise.toml node pin.
      'scripts/lib/prefer-mise-node.sh',
      'scripts/lib/node-runtime-pin.mts',
      'mise.toml',
      'scripts/test-tiers.ts',
      'scripts/lib/flaky-auto-quarantine.mts', // test-tiers.ts import closure
      'scripts/lib/kovo-tmpdir.mjs',
      'scripts/runtime-profile.ts',
      // runtime-profile.ts import closure (canonical kovo-paths scratch layout).
      'scripts/lib/kovo-paths.mts',
      'scripts/lib/pool-registry.mts',
      'scripts/lib/pool-profiles.mjs',
      'scripts/lib/fast-test-sandbox-cleanup.mts',
      'scripts/lib/fast-test-file-stream.mts', // run-fast-tests.sh unit pool
      'scripts/lib/gate-file-manifest.mts', // run-fast-tests.sh GATE_FILE_PLAN / GATE_FILE_VERDICT
      'scripts/lib/fast-test-hang-classifier.mts', // run-fast-tests.sh file verdicts (wall-cap TEST_TIMEOUT)
      'scripts/lib/dynamic-test-slots.mts', // run-fast-tests.sh auto-jobs live-headroom clamp
      'scripts/lib/kovo-state-dir.mts', // merge-stream.sh resolves the ciHeal state dir through it
      'scripts/kernel-manifest.json',
    ]) {
      copyFileSync(join(REPO_ROOT, rel), join(repo, rel))
    }
    symlinkSync(join(REPO_ROOT, 'scripts/gen-kernel-manifest.ts'), join(repo, 'scripts/gen-kernel-manifest.ts'))
    // merge-stream's sweep-mark CLI (a real PASS landing): symlinked so its import closure resolves in the real repo.
    symlinkSync(join(REPO_ROOT, 'scripts/lib/merge-stream-sweep-mark.mts'), join(repo, 'scripts/lib/merge-stream-sweep-mark.mts'))
    // The gate's one typecheck path, committed as a symlink so merge-stream slot worktrees ship it too.
    shipGateTscHelper(repo)

    // Lightweight stub static/trailer scripts that record every invocation to GATE_CHECK_LOG.
    // Same ESM `type: module` package scope as the mini repo; committed as symlinks (see above).
    writeFileSync(join(stubDir, 'package.json'), JSON.stringify({ private: true, type: 'module' }) + '\n')
    for (const name of STATIC_CHECK_STUBS) {
      const stubTarget = join(stubDir, name.replace(/\.m?ts$/, '.mjs'))
      writeFileSync(
        stubTarget,
        `import { appendFileSync } from 'node:fs'\n` +
          `const log = process.env.GATE_CHECK_LOG\n` +
          `if (log) appendFileSync(log, ${JSON.stringify(name)} + '\\n')\n` +
          `console.log(${JSON.stringify(`PASS: ${name}`)})\n`,
      )
      symlinkSync(stubTarget, join(repo, 'scripts', name))
    }

    // Minimal wiring-invariant anchor files + typed source module.
    writeFileSync(
      join(repo, 'src/server/execution.ts'),
      `export function evaluateDispatchStop(): boolean { return false }\n` +
        `export function planMultiTrialExpansion(): number { return 1 }\n`,
    )
    writeFileSync(
      join(repo, 'src/server/store.ts'),
      `export const TAG = 'invariant.confirmation_evidence'\n` +
        `export const SQL = 'findings_confirmation_evidence_insert'\n` +
        `export function enforceConfirmationEvidence(): boolean { return true }\n`,
    )
    writeFileSync(
      join(repo, 'src/mod.ts'),
      `export function addNumbers(a: number, b: number): number { return a + b }\n`,
    )
    // Ambient declarations for the only `node:*` APIs the fixture tests use (see tsconfig `types: []`).
    writeFileSync(
      join(repo, 'src/node-ambient.d.ts'),
      `declare module 'node:assert/strict' {\n` +
        `  const assert: { equal(actual: unknown, expected: unknown): void; fail(message?: string): never }\n` +
        `  export default assert\n` +
        `}\n` +
        `declare module 'node:test' {\n` +
        `  export function test(name: string, fn: () => void | Promise<void>): void\n` +
        `}\n` +
        `declare module 'node:fs' {\n` +
        `  export function existsSync(path: string): boolean\n` +
        `}\n`,
    )

    writeFileSync(join(repo, 'ARCHITECTURE.md'), '# Architecture\n')
    writeFileSync(join(repo, 'docs/guide.md'), '# Guide\n')
    writeFileSync(join(repo, '.github/workflows/release.yml'), 'name: Release\n')
    writeFileSync(
      join(repo, 'tests/QUARANTINE.json'),
      JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }, null, 2) + '\n',
    )

    // Placeholder files matching EXCLUDE_SPECS in run-fast-tests.sh so full-mode stale-exclude checks pass.
    const excludedPlaceholders = [
      'tests/boundaries-docker.test.ts',
      'tests/v2-upgrades.test.ts',
      'tests/v3-boundaries.test.ts',
      'tests/v4-boundaries.test.ts',
      'tests/v4-e2e-tiers.test.ts',
      'tests/v4-m1-schema-verify-routing.test.ts',
      'tests/v4-m3-worker-sast-templates.test.ts',
      'tests/v4-m5-lab-iast-ui.test.ts',
      'tests/v5-gate-worker-lifecycle.test.ts',
      'tests/v5-m4-sast-templates-patch.test.ts',
      'tests/v6-verify.test.ts',
      'tests/e2e-ui-journeys.test.ts',
      'tests/e2e-findings-ux.test.ts',
      'tests/ui-polish-foundation.test.ts',
      'tests/ui-polish-projects.test.ts',
      'tests/ui-polish-run-workbench.test.ts',
      'tests/v7-realism1-spa.test.ts',
    ]
    for (const rel of excludedPlaceholders) {
      writeFileSync(join(repo, rel), '// excluded placeholder\n')
    }

    // Two fast behavioral tests: `some-fast.test.ts` and `unrelated-sentinel.test.ts`.
    // Both print deterministic markers into stdout (captured by TAP / summary) and check
    // `tests/some-fast.test.ts` vs `tests/unrelated-sentinel.test.ts`.
    writeFileSync(
      join(repo, 'tests/some-fast.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `import { addNumbers } from '../src/mod.ts'\n` +
        `test('some-fast adds numbers', () => {\n` +
        `  assert.equal(addNumbers(2, 3), 5)\n` +
        `})\n`,
    )
    writeFileSync(
      join(repo, 'tests/unrelated-sentinel.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { existsSync } from 'node:fs'\n` +
        `import { test } from 'node:test'\n` +
        `import { addNumbers } from '../src/mod.ts'\n` +
        `test('unrelated sentinel runs only in full gate', () => {\n` +
        `  assert.equal(addNumbers(10, 5), 15)\n` +
        `  if (existsSync('tests/.fail-unrelated-sentinel')) {\n` +
        `    assert.fail('UNRELATED_SENTINEL_EXECUTED')\n` +
        `  }\n` +
        `})\n`,
    )

    git('add', '.')
    git('commit', '-m', 'initial mini repo')
    const baseSha = git('rev-parse', 'HEAD')
    // BH7: merge-stream reuses the root build/ only when its stamp proves which commit built it.
    writeFileSync(join(repo, 'build/.kovo-build-sha'), `${baseSha}\n`)
    return { repo, baseSha }
  }

  /**
   * Per-case fixture repo. Copy and `git` are async on purpose: the `concurrency: true` suite below shares one event
   * loop, so a synchronous child (`execFileSync('git')`, ~80 per file) froze every sibling case and charged that
   * wall time to whichever per-case timeout was running (the 25s docs-only case flaked under a loaded gate).
   */
  async function createMiniGateRepo(t: { after: (fn: () => void) => void }): Promise<{
    repo: string
    git: GitFn
    baseSha: string
  }> {
    assert.ok(gateRepoTemplate, 'gate repo template must be built in before()')
    const { baseSha } = gateRepoTemplate
    const repo = makeTempDir(t, 'kovo-gate-spd-')
    await cp(gateRepoTemplate.repo, repo, { recursive: true, verbatimSymlinks: true })
    const git: GitFn = async (...args) => (await execFileAsync('git', args, { cwd: repo, encoding: 'utf8' })).stdout.trim()

    // Symlink node_modules AFTER initial commit (never tracked in git, matching real worktrees).
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(repo, 'node_modules'))
    return { repo, git, baseSha }
  }

  /**
   * Shared-fixture cleanup for a sequential step suite: every step case reuses one mini repo, torn down
   * (in reverse registration order) after the suite's last step. Must be called inside a `describe` body.
   */
  function suiteScope(): { after: (fn: () => void) => void } {
    const cleanups: Array<() => void> = []
    after(() => {
      for (const fn of cleanups.reverse()) fn()
    })
    return { after: fn => cleanups.push(fn) }
  }

  interface SpawnResult {
    status: number | null
    stdout: string
    stderr: string
  }

  /**
   * Hermetic home for every gate child. worker-gate.sh / merge-stream.sh / run-fast-tests.sh default their tsc host
   * seed, merge slots, compile cache, timings and state under `$HOME/.cache/kovo` / `$HOME/.config/kovo`
   * (`${XDG_CACHE_HOME:-$HOME/.cache}`), so an inherited HOME made these cases read the operator's live tsc seed and
   * contend on its locks with real gates. One temp HOME per file (shared by its cases, like the repo template), with
   * the inherited host-rooted KOVO_* dirs dropped; a case that needs a dir still passes it explicitly.
   */
  const gateHome = mkdtempSync(join(tmpdir(), 'kovo-gate-spd-home-'))
  after(() => rmSync(gateHome, { recursive: true, force: true }))
  const HOST_ROOTED_ENV = [
    'KOVO_STATE_DIR',
    'KOVO_GATE_STATE_DIR',
    'KOVO_TSC_CACHE_DIR',
    'KOVO_TSC_CACHE_FILE',
    'KOVO_MERGE_SLOTS_DIR',
    'KOVO_FAST_TEST_TIMINGS',
    'KOVO_FAST_TEST_COMPILE_CACHE',
  ] as const
  function gateEnv(): NodeJS.ProcessEnv {
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: gateHome,
      XDG_CACHE_HOME: join(gateHome, '.cache'),
      XDG_CONFIG_HOME: join(gateHome, '.config'),
      XDG_STATE_HOME: join(gateHome, '.local', 'state'),
    }
    for (const k of HOST_ROOTED_ENV) delete env[k]
    return env
  }

  /**
   * Async twin of `spawnSync` (same status/stdout/stderr contract). Gate runs are long-lived child
   * processes; awaiting them instead of blocking lets the `concurrency: true` tests below overlap.
   */
  function spawnAsync(cmd: string, args: string[], opts: { cwd: string; env: NodeJS.ProcessEnv }): Promise<SpawnResult> {
    return new Promise((resolvePromise, reject) => {
      // Every gate spawn here runs in a synthetic mini-repo: opt in to fixture-only static check registration.
      const env = { ...opts.env, KOVO_GATE_FIXTURE_REPO: '1' }
      const child = spawn(cmd, args, { cwd: opts.cwd, env, stdio: ['ignore', 'pipe', 'pipe'] })
      let stdout = ''
      let stderr = ''
      child.stdout.setEncoding('utf8').on('data', (d: string) => {
        stdout += d
      })
      child.stderr.setEncoding('utf8').on('data', (d: string) => {
        stderr += d
      })
      child.on('error', reject)
      child.on('close', status => resolvePromise({ status, stdout, stderr }))
    })
  }

  async function readPlan(repo: string, extraArgs: string[] = [], envOverrides: Record<string, string | undefined> = {}): Promise<ScopePlan> {
    const env = gateEnv()
    delete env.KOVO_GATE_FULL
    delete env.KOVO_GATE_BASE_REF
    delete env.KOVO_CONTRACT_BASE
    for (const [k, v] of Object.entries(envOverrides)) {
      if (v === undefined) delete env[k]
      else env[k] = v
    }
    const res = await spawnAsync('bash', ['scripts/worker-gate.sh', '--print-plan', ...extraArgs], { cwd: repo, env })
    assert.equal(res.status, 0, `--print-plan failed: ${res.stderr}`)
    return JSON.parse(res.stdout) as ScopePlan
  }

  function runWorkerGate(
    cwd: string,
    extraArgs: string[] = [],
    envOverrides: Record<string, string | undefined> = {},
  ): Promise<SpawnResult> {
    const env = gateEnv()
    delete env.KOVO_GATE_FULL
    delete env.KOVO_GATE_BASE_REF
    delete env.KOVO_CONTRACT_BASE
    delete env.KOVO_TSC_CACHE_FILE
    delete env.KOVO_TSC_CACHE_DIR
    delete env.KOVO_GATE_TSC_CACHE
    delete env.KOVO_NO_TSC_CACHE
    delete env.KOVO_TSC_INCREMENTAL
    for (const [k, v] of Object.entries(envOverrides)) {
      if (v === undefined) delete env[k]
      else env[k] = v
    }
    return spawnAsync('bash', ['scripts/worker-gate.sh', ...extraArgs], { cwd, env })
  }

  describe('Worker gate scoping and typecheck cache', { concurrency: true }, () => {
  let templateRoot = ''
  before(() => {
    templateRoot = mkdtempSync(join(tmpdir(), 'kovo-gate-spd-tpl-'))
    gateRepoTemplate = buildGateRepoTemplate(templateRoot)
  })
  after(() => {
    gateRepoTemplate = null
    if (templateRoot) rmSync(templateRoot, { recursive: true, force: true })
  })

  test('Docs-only diffs run kernel review and skip tsc and fast suites', async (t) => {
    const { repo, git, baseSha } = await createMiniGateRepo(t)
    const logDir = makeTempDir(t, 'kovo-checklog-')
    const checkLog = join(logDir, 'checks.log')
    const cacheFile = join(logDir, 'main.tsbuildinfo')

    await git('checkout', '-b', 'feat/docs-only')
    writeFileSync(join(repo, 'docs/guide.md'), '# Updated Guide\n')
    writeFileSync(join(repo, 'docs/foo.md'), '# New Doc\n')
    await git('add', 'docs/guide.md', 'docs/foo.md')
    await git('commit', '-m', 'docs: update guide and add docs/foo.md')

    const res = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: baseSha,
      GATE_CHECK_LOG: checkLog,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.equal(res.status, 0, `docs-only worker-gate failed:\n${res.stdout}\n${res.stderr}`)
    assert.ok(res.stdout.includes('FAST_LANE=docs-only (files=2)'), `expected docs-only mode:\n${res.stdout}`)
    assert.ok(res.stdout.includes('typecheck: SKIPPED'), `expected tsc SKIPPED:\n${res.stdout}`)
    assert.ok(res.stdout.includes('unwired-export ratchet: SKIPPED'), `expected check-unwired SKIPPED:\n${res.stdout}`)
    assert.ok(res.stdout.includes('fast-tests: SKIPPED'), `expected fast-tests SKIPPED:\n${res.stdout}`)
    assert.equal(existsSync(join(repo, '.kovo/tsc.tsbuildinfo')), false, 'tsc must not have run on non-TS diff')

    const ranChecks = readFileSync(checkLog, 'utf8').trim().split('\n')
    assert.ok(ranChecks.includes('check-kernel-review.ts'), 'kernel review must still run')
    assert.equal(ranChecks.includes('check-unwired.ts'), false, 'check-unwired must be skipped when ARCHITECTURE.md untouched')

    // Touching ARCHITECTURE.md MUST still run check-unwired.ts (since it checks ARCHITECTURE.md citations) while skipping tsc + fast-tests.
    writeFileSync(checkLog, '')
    writeFileSync(join(repo, 'ARCHITECTURE.md'), '# Architecture\n\nUpdated section.\n')
    const archRes = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: baseSha,
      GATE_CHECK_LOG: checkLog,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.equal(archRes.status, 0, `ARCHITECTURE.md narrow gate failed:\n${archRes.stdout}\n${archRes.stderr}`)
    assert.ok(archRes.stdout.includes('typecheck: SKIPPED'), 'ARCHITECTURE.md still skips tsc')
    assert.ok(archRes.stdout.includes('fast-tests: SKIPPED'), 'ARCHITECTURE.md still skips fast tests')
    const archChecks = readFileSync(checkLog, 'utf8').trim().split('\n')
    assert.ok(archChecks.includes('check-unwired.ts'), 'ARCHITECTURE.md change MUST run check-unwired.ts')
  })

  describe('Test-only diffs run incremental tsc and the touched test suite', { concurrency: false }, () => {
  const scope = suiteScope()
  let repo = ''
  let cacheFile = ''
  let armedBase = ''
  before(async () => {
    const fx = await createMiniGateRepo(scope)
    const { git, baseSha } = fx
    repo = fx.repo
    cacheFile = join(makeTempDir(scope, 'kovo-testonly-'), 'main.tsbuildinfo')

    // Ship the real graph-lane selector (symlinked: its import closure resolves in the real repo) on main.
    symlinkSync(join(REPO_ROOT, 'scripts/lib/gate-lane-plan.mts'), join(repo, 'scripts/lib/gate-lane-plan.mts'))
    git('add', 'scripts/lib/gate-lane-plan.mts')
    // Arm the unrelated sentinel by committing a marker on main? Instead, put a failing unrelated test on main!
    writeFileSync(
      join(repo, 'tests/unrelated-sentinel.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `test('unrelated sentinel fails if full corpus runs', () => {\n` +
        `  assert.fail('UNRELATED_SENTINEL_MUST_NOT_RUN')\n` +
        `})\n`,
    )
    await git('add', 'tests/unrelated-sentinel.test.ts')
    await git('commit', '-m', 'arm unrelated sentinel on main')
    armedBase = await git('rev-parse', 'HEAD')
    assert.notEqual(armedBase, baseSha)

    // Branch touching ONLY `tests/some-fast.test.ts`.
    await git('checkout', '-b', 'feat/test-only')
    writeFileSync(
      join(repo, 'tests/some-fast.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `import { addNumbers } from '../src/mod.ts'\n` +
        `test('some-fast adds numbers', () => {\n` +
        `  assert.equal(addNumbers(4, 6), 10)\n` +
        `})\n`,
    )
    await git('add', 'tests/some-fast.test.ts')
    await git('commit', '-m', 'test: update some-fast assertion')
  })

  test('A test-only diff runs incremental tsc and only the touched test file', async () => {
    const res = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: armedBase,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.equal(res.status, 0, `test-only gate should pass without running unrelated sentinel:\n${res.stdout}\n${res.stderr}`)
    assert.ok(res.stdout.includes('mode=graph (gate graph-scoped: 1/'), `expected graph-lane mode:\n${res.stdout}`)
    assert.ok(res.stdout.includes('PASS: typecheck'), `expected tsc to run on test-only diff:\n${res.stdout}`)
    assert.ok(res.stdout.includes('Scoped fast-test run: 1/1 file(s) selected'), `expected scoped 1/1 fast-test run:\n${res.stdout}`)
    assert.ok(res.stdout.includes('1/1 files passed, 0 failed'), `expected exactly 1 test file executed:\n${res.stdout}`)
    assert.equal(res.stdout.includes('UNRELATED_SENTINEL_MUST_NOT_RUN'), false)
  })

  test('A type error in a test-only diff fails the scoped gate', async () => {
    // Introduce a TypeScript type error in `tests/some-fast.test.ts` -> MUST fail tsc!
    writeFileSync(
      join(repo, 'tests/some-fast.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `import { addNumbers } from '../src/mod.ts'\n` +
        `test('some-fast type error', () => {\n` +
        `  assert.equal(addNumbers('bad', 6), 10)\n` +
        `})\n`,
    )
    const badRes = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: armedBase,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.notEqual(badRes.status, 0, 'type error in narrow test-only diff MUST fail worker-gate')
    assert.ok(badRes.stdout.includes('TS2345'), `expected TS2345 diagnostic:\n${badRes.stdout}`)
  })
  })

  // Steps run in order on one shared armed repo; each step is its own case so no single case chains
  // every plan probe plus the full end-to-end gate run under a loaded runner.
  describe('Protected paths, empty diffs, and invalid bases fail closed to the full gate', { concurrency: false }, () => {
  const scope = suiteScope()
  let repo = ''
  let git: GitFn = () => assert.fail('fixture not built')
  let cacheFile = ''
  let armedBase = ''
  before(async () => {
    ;({ repo, git } = await createMiniGateRepo(scope))
    cacheFile = join(makeTempDir(scope, 'kovo-full-'), 'main.tsbuildinfo')

    // Arm unrelated sentinel on main so FULL gate provably executes it.
    writeFileSync(
      join(repo, 'tests/unrelated-sentinel.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `test('unrelated sentinel proves full corpus ran', () => {\n` +
        `  assert.fail('FULL_CORPUS_RAN_SENTINEL')\n` +
        `})\n`,
    )
    await git('add', 'tests/unrelated-sentinel.test.ts')
    await git('commit', '-m', 'arm sentinel')
    armedBase = await git('rev-parse', 'HEAD')
  })

  test('3a/3b. Empty diffs and invalid bases plan the full gate', async () => {
    // 3a. Empty diff on clean main -> fail closed to full!
    const emptyPlan = await readPlan(repo, [], { KOVO_GATE_BASE_REF: armedBase })
    assert.equal(emptyPlan.mode, 'full')
    assert.equal(emptyPlan.runTsc, true)
    assert.equal(emptyPlan.fastTestMode, 'full')

    // 3b. Invalid base ref -> fail closed to full!
    const badBasePlan = await readPlan(repo, [], { KOVO_GATE_BASE_REF: 'nonexistent-ref-xyz' })
    assert.equal(badBasePlan.mode, 'full')
    assert.equal(badBasePlan.runTsc, true)
    assert.equal(badBasePlan.fastTestMode, 'full')
  })

  test('3c. Protected paths plan the full gate', async () => {
    // 3c. Protected paths classify as full.
    const fullTriggerFiles: Array<{ rel: string; content: string }> = [
      { rel: 'src/mod.ts', content: 'export function addNumbers(a: number, b: number): number { return a + b + 0 }\n' },
      { rel: 'worker/tool.ts', content: 'export const w = 1\n' },
      { rel: 'benchmarks/bench.ts', content: 'export const b = 1\n' },
      { rel: 'public/asset.txt', content: 'hi\n' },
      { rel: 'tsconfig.json', content: readFileSync(join(repo, 'tsconfig.json'), 'utf8') + '\n' },
      { rel: 'package.json', content: readFileSync(join(repo, 'package.json'), 'utf8') + '\n' },
      { rel: '.github/workflows/release.yml', content: 'name: Release\n# tweaked\n' },
      { rel: 'tests/parity/case.json', content: '{}\n' },
      { rel: 'tests/QUARANTINE.json', content: '{\n  "version": 2,\n  "maxQuarantinedCases": 0,\n  "entries": []\n}\n' },
      { rel: '.githooks/reference-transaction', content: '#!/usr/bin/env bash\n' },
      { rel: 'src/server/proof-receipt.ts', content: 'export const kernelFile = true\n' },
    ]

    for (const item of fullTriggerFiles) {
      await git('reset', '--hard', armedBase)
      await git('checkout', '-B', 'feat/probe-full', armedBase)
      await git('clean', '-fd', '-e', 'node_modules', '-e', 'build')
      const abs = join(repo, item.rel)
      mkdirSync(resolve(abs, '..'), { recursive: true })
      writeFileSync(abs, item.content)
      const plan = await readPlan(repo, [], { KOVO_GATE_BASE_REF: armedBase })
      assert.equal(plan.mode, 'full', `expected FULL gate for ${item.rel}, got: ${JSON.stringify(plan)}`)
      assert.equal(plan.runTsc, true, `expected tsc for ${item.rel}`)
      assert.equal(plan.runUnwired, true, `expected check-unwired for ${item.rel}`)
      assert.equal(plan.fastTestMode, 'full', `expected full fast tests for ${item.rel}`)
    }
  })

  test('3d. A src/ diff runs the full corpus end to end', async () => {
    // 3d. This fixture ships no graph selector (scripts/lib/gate-graph-select.mts), so a `src/mod.ts` change fails
    // closed to the FULL corpus (hitting the unrelated sentinel!).
    await git('reset', '--hard', armedBase)
    await git('checkout', '-B', 'feat/src-change', armedBase)
    await git('clean', '-fd', '-e', 'node_modules', '-e', 'build')
    writeFileSync(join(repo, 'src/mod.ts'), 'export function addNumbers(a: number, b: number): number { return a + b }\n// edit\n')
    await git('add', 'src/mod.ts')
    await git('commit', '-m', 'refactor: touch src/mod.ts')

    const srcRes = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: armedBase,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.notEqual(srcRes.status, 0, 'src/ diff must run full corpus and hit armed sentinel')
    assert.ok(
      srcRes.stdout.includes('mode=full (touches code/config path: src/mod.ts; graph selector not shipped)'),
      `expected full mode for src/mod.ts:\n${srcRes.stdout}`,
    )
    assert.ok(srcRes.stdout.includes('FULL_CORPUS_RAN_SENTINEL'), `expected unrelated sentinel to execute:\n${srcRes.stdout}`)
  })
  })

  describe('KOVO_GATE_FULL=1 and --full override path scoping in worker-gate.sh and merge-stream.sh', { concurrency: false }, () => {
  const scope = suiteScope()
  let repo = ''
  let git: GitFn = () => assert.fail('fixture not built')
  let stateDir = ''
  let checkLog = ''
  let cacheFile = ''
  let armedBase = ''
  before(async () => {
    ;({ repo, git } = await createMiniGateRepo(scope))
    const logDir = makeTempDir(scope, 'kovo-override-')
    stateDir = join(logDir, 'state')
    checkLog = join(logDir, 'checks.log')
    cacheFile = join(logDir, 'main.tsbuildinfo')

    // Arm unrelated sentinel on main.
    writeFileSync(
      join(repo, 'tests/unrelated-sentinel.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `test('sentinel proves --full ran all suites', () => {\n` +
        `  assert.fail('FORCED_FULL_HIT_SENTINEL')\n` +
        `})\n`,
    )
    await git('add', 'tests/unrelated-sentinel.test.ts')
    await git('commit', '-m', 'arm sentinel')
    armedBase = await git('rev-parse', 'HEAD')

    // Pure non-code branch that would normally narrow-scope and PASS.
    await git('checkout', '-b', 'feat/docs-only')
    writeFileSync(join(repo, 'docs/foo.md'), '# Narrow docs change\n')
    await git('add', 'docs/foo.md')
    await git('commit', '-m', 'docs: add foo.md')
  })

  test('worker-gate.sh: a docs diff narrows by default; --full plans the full gate', async () => {
    // Sanity check: without override, narrow diff PASSES (sentinel skipped).
    const narrowRes = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: armedBase,
      GATE_CHECK_LOG: checkLog,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.equal(narrowRes.status, 0, `expected narrow pass without override:\n${narrowRes.stdout}\n${narrowRes.stderr}`)

    // `--full --print-plan` on worker-gate.sh forces mode=full.
    const fullFlagPlan = await readPlan(repo, ['--full'], { KOVO_GATE_BASE_REF: armedBase })
    assert.equal(fullFlagPlan.mode, 'full')
    assert.equal(fullFlagPlan.runTsc, true)
    assert.equal(fullFlagPlan.fastTestMode, 'full')
  })

  test('worker-gate.sh: KOVO_GATE_FULL=1 runs the full gate on a docs diff', async () => {
    // `KOVO_GATE_FULL=1` forces FULL execution -> runs tsc + check-unwired + sentinel -> FAILS on sentinel!
    writeFileSync(checkLog, '')
    const envFullRes = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: armedBase,
      KOVO_GATE_FULL: '1',
      GATE_CHECK_LOG: checkLog,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.notEqual(envFullRes.status, 0, 'KOVO_GATE_FULL=1 must force full corpus and hit sentinel')
    assert.ok(envFullRes.stdout.includes('mode=full'), `expected mode=full:\n${envFullRes.stdout}`)
    assert.ok(envFullRes.stdout.includes('FORCED_FULL_HIT_SENTINEL'), `expected sentinel failure:\n${envFullRes.stdout}`)
    assert.ok(readFileSync(checkLog, 'utf8').includes('check-unwired.ts'), 'KOVO_GATE_FULL=1 must run check-unwired.ts')
  })

  test('merge-stream.sh: a docs branch narrows by default', async () => {
    // `merge-stream.sh` without `--full` on pure docs branch -> narrow-scoped -> PASSES (dry-run)!
    await git('checkout', 'main')
    const msNarrow = await spawnAsync(
      'bash',
      ['scripts/merge-stream.sh', 'feat/docs-only', '--base', 'main', '--dry-run', '--skip-ci-check', '--skip-kernel-review', '--json', '--verbose'],
      {
        cwd: repo,
        env: {
          ...gateEnv(),
          KOVO_GATE_STATE_DIR: stateDir,
          KOVO_TSC_CACHE_FILE: cacheFile,
          KOVO_MERGE_SLOTS_DIR: join(stateDir, 'merge-slots'),
        },
      },
    )
    assert.equal(msNarrow.status, 0, `merge-stream narrow dry-run should pass:\n${msNarrow.stdout}\n${msNarrow.stderr}`)
    assert.ok(msNarrow.stderr.includes('mode=docs-only'), `expected docs-only mode inside merge-stream:\n${msNarrow.stderr}`)
  })

  test('merge-stream.sh: --full forces the full gate on a docs branch', async () => {
    // `merge-stream.sh --full` on the SAME pure docs branch -> forces KOVO_GATE_FULL=1 -> hits sentinel -> FAILS!
    const msFull = await spawnAsync(
      'bash',
      ['scripts/merge-stream.sh', 'feat/docs-only', '--base', 'main', '--dry-run', '--full', '--skip-ci-check', '--skip-kernel-review', '--json', '--verbose'],
      {
        cwd: repo,
        env: {
          ...gateEnv(),
          KOVO_GATE_STATE_DIR: stateDir,
          KOVO_TSC_CACHE_FILE: cacheFile,
          KOVO_MERGE_SLOTS_DIR: join(stateDir, 'merge-slots'),
        },
      },
    )
    assert.notEqual(msFull.status, 0, 'merge-stream --full must force full gate and hit sentinel')
    assert.ok(msFull.stderr.includes('mode=full'), `expected mode=full under merge-stream --full:\n${msFull.stderr}`)
    assert.ok(msFull.stderr.includes('FORCED_FULL_HIT_SENTINEL'), `expected sentinel hit under merge-stream --full:\n${msFull.stderr}`)
  })

  test('merge-stream.sh: local parked in the registry with no placeable remote is GATE_UNAVAILABLE, never a local gate', async () => {
    // The pool is in play only with a scheduler (the docs cases above have none, so local stays enabled). Ship the
    // registry reader + pick parser (symlinks: their import closures resolve in the real checkout; git-excluded so
    // the tree stays clean) and a scheduler shim that never places a remote; the registry parks `local`.
    const poolTooling = ['scripts/lib/post-job-remote-offload.mts', 'scripts/lib/merge-gate-placement.mjs']
    for (const rel of poolTooling) {
      symlinkSync(join(REPO_ROOT, rel), join(repo, rel))
      appendFileSync(join(repo, '.git/info/exclude'), `/${rel}\n`)
    }
    const shimDir = makeTempDir(scope, 'kovo-local-off-')
    const trace = join(shimDir, 'pool-trace')
    const scheduler = join(shimDir, 'scheduler.mjs')
    writeFileSync(
      scheduler,
      `import { appendFileSync } from 'node:fs'\n` +
        `const argv = process.argv.slice(2)\n` +
        `appendFileSync(${JSON.stringify(trace)}, argv.join(' ') + '\\n')\n` +
        `if (argv[0] === 'pick') console.log(JSON.stringify({ action: 'wait', reason: 'no_eligible_node' }))\n`,
    )
    const env = gateEnv()
    for (const k of ['CI', 'GITHUB_ACTIONS', 'KOVO_POOL_OFF', 'KOVO_MERGE_REMOTE_GATE']) delete env[k]
    try {
      const ms = await spawnAsync(
        'bash',
        [
          'scripts/merge-stream.sh', 'feat/docs-only', '--base', 'main', '--dry-run',
          '--skip-ci-check', '--skip-kernel-review', '--json', '--verbose',
        ],
        {
          cwd: repo,
          env: {
            ...env,
            KOVO_GATE_STATE_DIR: stateDir,
            KOVO_STATE_DIR: shimDir,
            KOVO_TSC_CACHE_FILE: cacheFile,
            KOVO_MERGE_SLOTS_DIR: join(stateDir, 'merge-slots'),
            KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }, { name: 'w1' }] }),
            KOVO_POOL_SCHEDULER_BIN: scheduler,
            KOVO_POOL_LEASES_PATH: join(shimDir, 'pool-leases.json'),
            KOVO_MERGE_GATE_PLACE_WAIT_SEC: '0',
          },
        },
      )
      const out = `${ms.stdout}\n${ms.stderr}`
      assert.equal(ms.status, 75, `local disabled + no remote must be a retriable GATE_UNAVAILABLE:\n${out}`)
      assert.equal(JSON.parse(ms.stdout.trim().split('\n').at(-1) ?? '{}').status, 'GATE_UNAVAILABLE', out)
      assert.ok(ms.stderr.includes('merge-stream: local node disabled; no local gate'), out)
      assert.ok(!ms.stderr.includes('mode=docs-only'), `worker-gate must never run on this host:\n${out}`)
      const picks = readFileSync(trace, 'utf8')
      assert.ok(picks.split('\n').some(l => l.startsWith('pick --job merge-gate ')), `placement consulted the pool:\n${picks}`)
      assert.ok(!picks.includes('--node-name local'), `no local-first pin with local parked:\n${picks}`)
      assert.equal(await git('rev-parse', 'main'), armedBase, 'main left untouched')
    } finally {
      for (const rel of poolTooling) rmSync(join(repo, rel), { force: true })
    }
  })
  })

  // Steps 5a-5e share one repo + base-keyed tsc cache (5a seeds it once); each step is its own case so the
  // six chained gate pipelines never have to fit one per-case timeout on a loaded runner.
  describe('5. Base-keyed tsc cache seeds other worktrees, stays out of git status, fails type errors', { concurrency: false }, () => {
  const scope = suiteScope()
  let repo = ''
  let git: GitFn = () => assert.fail('fixture not built')
  let cacheDir = ''
  let cacheFile = ''
  let stateDir = ''
  let wt2 = ''
  before(async () => {
    ;({ repo, git } = await createMiniGateRepo(scope))
    // The base-keyed cache refuses /tmp and keys on package-lock.json (without one: a clean tsc and no .kovo/ transport).
    mkdirSync(join(REPO_ROOT, '.kovo'), { recursive: true })
    cacheDir = mkdtempSync(join(REPO_ROOT, '.kovo', 'gate-spd-tsc-cache-'))
    scope.after(() => rmSync(cacheDir, { recursive: true, force: true }))
    cacheFile = join(cacheDir, 'main.tsbuildinfo')
    stateDir = join(makeTempDir(scope, 'kovo-tsc-state-'), 'state')
    writeFileSync(join(repo, 'package-lock.json'), '{"lockfileVersion":3}\n')
    await git('add', 'package-lock.json')
    await git('commit', '-m', 'add lockfile (tsc cache key input)')
  })

  test('5a. A clean main PASS writes the local tsbuildinfo transport, never the host seed, and keeps git status clean', async () => {
    // 5a. Run worker-gate.sh on clean `main` -> the helper writes `.kovo/tsc.tsbuildinfo` (+ `.sha` = HEAD) and the
    //     base-keyed cache entry; promoting the host seed (KOVO_TSC_CACHE_FILE) is merge-stream's job (5e).
    const mainRes = await runWorkerGate(repo, [], {
      KOVO_GATE_FULL: '1',
      KOVO_TSC_CACHE_FILE: cacheFile,
      KOVO_TSC_CACHE_DIR: cacheDir,
    })
    assert.equal(mainRes.status, 0, `main worker-gate failed:\n${mainRes.stdout}\n${mainRes.stderr}`)
    assert.ok(mainRes.stdout.includes('typecheck: seed=cold tree='), `expected a cold first typecheck:\n${mainRes.stdout}`)
    const localInfo = join(repo, '.kovo/tsc.tsbuildinfo')
    assert.ok(existsSync(localInfo), 'local .kovo/tsc.tsbuildinfo must be created')
    assert.equal(readFileSync(`${localInfo}.sha`, 'utf8').trim(), await git('rev-parse', 'HEAD'), 'transport stamp must name HEAD')
    const localParsed = JSON.parse(readFileSync(localInfo, 'utf8')) as { fileNames: string[]; version: string }
    assert.ok(Array.isArray(localParsed.fileNames) && localParsed.fileNames.length > 0, 'local tsbuildinfo must have fileNames')
    assert.ok(typeof localParsed.version === 'string' && localParsed.version.length > 0, 'local tsbuildinfo must have TS version')
    assert.equal(existsSync(cacheFile), false, 'worker-gate must never publish the host seed (merge-stream promotes it)')
    assert.equal(await git('status', '--porcelain'), '', 'git status --porcelain MUST remain 100% clean after incremental tsc')
  })

  test('5b. A second worktree at a different depth runs seeded incremental tsc', async () => {
    assert.ok(existsSync(join(repo, '.kovo/tsc.tsbuildinfo.sha')), '5b needs the green base-keyed cache run from 5a')
    // 5b. Create a second detached worktree at a DIFFERENT nested path depth with symlinked node_modules.
    const wtParent = makeTempDir(scope, 'kovo-wt-depth-')
    wt2 = join(wtParent, 'nested/deep/wt2')
    mkdirSync(join(wtParent, 'nested/deep'), { recursive: true })
    await git('worktree', 'add', '--quiet', '--detach', wt2, 'HEAD')
    scope.after(() => {
      try {
        execFileSync('git', ['worktree', 'remove', '--force', wt2], { cwd: repo, stdio: 'ignore' })
      } catch {}
    })
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(wt2, 'node_modules'))

    // Touch a single test file in wt2 so incremental tsc runs seeded from 5a's base-keyed cache entry.
    writeFileSync(
      join(wt2, 'tests/some-fast.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `import { addNumbers } from '../src/mod.ts'\n` +
        `test('some-fast adds numbers in wt2', () => {\n` +
        `  assert.equal(addNumbers(7, 8), 15)\n` +
        `})\n`,
    )
    const wt2Res = await runWorkerGate(wt2, [], {
      KOVO_GATE_BASE_REF: await git('rev-parse', 'main'),
      KOVO_TSC_CACHE_FILE: cacheFile,
      KOVO_TSC_CACHE_DIR: cacheDir,
    })
    assert.equal(wt2Res.status, 0, `seeded wt2 worker-gate failed:\n${wt2Res.stdout}\n${wt2Res.stderr}`)
    assert.ok(wt2Res.stdout.includes('typecheck: seed=base-cache'), `expected 5a's base-keyed cache to seed wt2:\n${wt2Res.stdout}`)
    const wt2Info = join(wt2, '.kovo/tsc.tsbuildinfo')
    assert.ok(existsSync(wt2Info), 'wt2 must have its own local .kovo/tsc.tsbuildinfo')
    const wt2Parsed = JSON.parse(readFileSync(wt2Info, 'utf8')) as { fileNames: string[] }
    assert.ok(wt2Parsed.fileNames.some((f) => f.endsWith('src/mod.ts')), 'wt2 tsbuildinfo must include src/mod.ts')
    // Only our edited `tests/some-fast.test.ts` (never `.kovo/tsc.tsbuildinfo`) may show in git status!
    const wt2Status = (await execFileAsync('git', ['status', '--porcelain'], { cwd: wt2, encoding: 'utf8' })).stdout.trim()
    assert.equal(wt2Status.includes('.kovo'), false, `.kovo/ must never appear in git status: ${wt2Status}`)
  })

  test('5c. A type error in the warm seeded worktree fails closed', async () => {
    assert.ok(wt2 && existsSync(wt2), '5c needs the seeded worktree from 5b')
    // 5c. Deliberate type error in wt2 with warm cache MUST fail closed immediately!
    writeFileSync(
      join(wt2, 'tests/some-fast.test.ts'),
      `import { addNumbers } from '../src/mod.ts'\nexport const broken: string = addNumbers(1, 2)\n`,
    )
    const errRes = await runWorkerGate(wt2, [], {
      KOVO_GATE_BASE_REF: await git('rev-parse', 'main'),
      KOVO_TSC_CACHE_FILE: cacheFile,
      KOVO_TSC_CACHE_DIR: cacheDir,
    })
    assert.notEqual(errRes.status, 0, 'deliberate type error MUST fail even with warm incremental cache')
    assert.ok(errRes.stdout.includes('TS2322'), `expected TS2322 error diagnostic:\n${errRes.stdout}`)
  })

  test('5d. A corrupt host seed recovers cleanly', async () => {
    // 5d. A corrupt host seed is rejected by bootstrap and the typecheck recovers cold. A fresh cache dir forces a
    //     base-cache miss, and dropping the worktree transport keeps it from bootstrapping ahead of the host seed.
    const corruptCache = join(cacheDir, 'corrupt.tsbuildinfo')
    writeFileSync(corruptCache, '{not valid json!!!')
    rmSync(join(repo, '.kovo/tsc.tsbuildinfo'), { force: true })
    const recoverRes = await runWorkerGate(repo, [], {
      KOVO_GATE_FULL: '1',
      KOVO_TSC_CACHE_FILE: corruptCache,
      KOVO_TSC_CACHE_DIR: join(cacheDir, 'fresh'),
    })
    assert.equal(recoverRes.status, 0, `corrupt seed cache should recover cleanly:\n${recoverRes.stdout}\n${recoverRes.stderr}`)
    assert.ok(recoverRes.stdout.includes('typecheck: bootstrap seed rejected'), `expected the corrupt seed rejected:\n${recoverRes.stdout}`)
    assert.ok(recoverRes.stdout.includes('typecheck: seed=cold'), `expected a cold recovery:\n${recoverRes.stdout}`)
    assert.equal(readFileSync(corruptCache, 'utf8'), '{not valid json!!!', 'worker-gate never rewrites the host seed')
  })

  test('5e. merge-stream refreshes the host seed only on a real fast-forward PASS', async () => {
    assert.equal(existsSync(cacheFile), false, 'worker-gate PASSes (5a-5d) must leave the host seed to merge-stream')
    // 5e. `merge-stream.sh` promotes the slot gate's `.kovo/tsc.tsbuildinfo` to KOVO_TSC_CACHE_FILE on a real
    //     fast-forward PASS (and NOT on `--dry-run`) and preserves valid `refs/notes/merge-gate` stamping!
    await git('checkout', '-b', 'feat/add-helper', 'main')
    writeFileSync(
      join(repo, 'src/mod.ts'),
      `export function addNumbers(a: number, b: number): number { return a + b }\n` +
        `export function mulNumbers(a: number, b: number): number { return a * b }\n`,
    )
    await git('add', 'src/mod.ts')
    await git('commit', '-m', 'feat: add mulNumbers')
    const branchSha = await git('rev-parse', 'HEAD')
    await git('checkout', 'main')

    const msEnv = {
      ...gateEnv(),
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_TSC_CACHE_FILE: cacheFile,
      KOVO_TSC_CACHE_DIR: cacheDir,
      KOVO_MERGE_SLOTS_DIR: join(stateDir, 'merge-slots'),
      // A scoped PASS landing owes the post-merge full sweep; its detached runner sweeps nothing here.
      KOVO_POST_MERGE_SWEEP_CMD: 'true',
    }
    const dryMs = await spawnAsync(
      'bash',
      ['scripts/merge-stream.sh', 'feat/add-helper', '--base', 'main', '--dry-run', '--skip-ci-check', '--skip-kernel-review', '--json'],
      { cwd: repo, env: msEnv },
    )
    assert.equal(dryMs.status, 0, `merge-stream dry-run failed:\n${dryMs.stdout}\n${dryMs.stderr}`)
    assert.equal(existsSync(cacheFile), false, '--dry-run must NOT write the host seed cache')

    const realMs = await spawnAsync(
      'bash',
      ['scripts/merge-stream.sh', 'feat/add-helper', '--base', 'main', '--skip-ci-check', '--skip-kernel-review', '--json'],
      { cwd: repo, env: msEnv },
    )
    assert.equal(realMs.status, 0, `merge-stream real merge failed:\n${realMs.stdout}\n${realMs.stderr}`)
    assert.equal(await git('rev-parse', 'main'), branchSha, 'main must fast-forward to branchSha')
    assert.ok(existsSync(cacheFile), 'real merge-stream PASS must promote .kovo/tsc.tsbuildinfo to the host seed')
    const promoted = JSON.parse(readFileSync(cacheFile, 'utf8')) as { fileNames: string[]; version: string }
    assert.ok(promoted.fileNames.length > 0 && promoted.version.length > 0, 'promoted host seed must be a real tsbuildinfo')
    assert.equal(readFileSync(`${cacheFile}.sha`, 'utf8').trim(), branchSha, 'promoted host seed must be stamped with the landed tip')
    const mergeNote = await git('notes', '--ref=refs/notes/merge-gate', 'show', branchSha)
    assert.ok(mergeNote.startsWith('merge-gate: PASS '), `expected valid merge-gate note, got: ${mergeNote}`)
  })
  })

  /**
   * Arms a mini repo whose build/ is missing: a fake `npm run build` (HOLD=1 writes the completion
   * sentinel first, then hangs), a stub check-prod-deps that records whether the bundle existed when it
   * ran, one backend suite, and one build-consumer suite. Probe events land in `.gate-probe/events.log`.
   */
  async function armBackgroundPrebuildRepo(repo: string, git: GitFn, holdBuild: boolean, failCheck?: string): Promise<string> {
    rmSync(join(repo, 'build'), { recursive: true, force: true })
    const probeDir = join(repo, '.gate-probe')
    mkdirSync(probeDir, { recursive: true })
    const pkg = JSON.parse(readFileSync(join(repo, 'package.json'), 'utf8'))
    pkg.scripts.build = 'node fake-vite-build.mjs'
    writeFileSync(join(repo, 'package.json'), JSON.stringify(pkg, null, 2) + '\n')
    writeFileSync(
      join(repo, 'fake-vite-build.mjs'),
      `import { appendFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs'\n` +
        `const log = (e) => appendFileSync('.gate-probe/events.log', e + '\\n')\n` +
        `const bundle = () => { mkdirSync('build/server', { recursive: true }); mkdirSync('build/client', { recursive: true }); writeFileSync('build/server/server.js', '// bundle\\n') }\n` +
        (holdBuild
          ? `bundle()\nlog('build:hold')\nawait new Promise((r) => setTimeout(r, 60000))\nlog('build:hold-finished')\n`
          : // Overlap is an ordering handshake (the build finishes only after a backend suite started), never a
            // wall-clock race: a loaded runner can start the nested backend suite >20s in. The ceiling sits past
            // every per-case budget, so it only reaps an orphaned build after a real no-overlap regression.
            `const deadline = Date.now() + 120000\n` +
            `while (!existsSync('.gate-probe/backend-started') && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50))\n` +
            `log(existsSync('.gate-probe/backend-started') ? 'build:overlapped' : 'build:no-overlap')\n` +
            `bundle()\nlog('build:done')\n`),
    )
    rmSync(join(repo, 'scripts/check-prod-deps.ts'))
    writeFileSync(
      join(repo, 'scripts/check-prod-deps.ts'),
      `import { appendFileSync, existsSync } from 'node:fs'\n` +
        `appendFileSync('.gate-probe/events.log', 'prod-deps:bundle=' + existsSync('build/server/server.js') + '\\n')\n` +
        `console.log('PASS: check-prod-deps.ts')\n`,
    )
    writeFileSync(
      join(repo, 'src/node-ambient-probe.d.ts'),
      `declare module 'node:fs' {\n` +
        `  export function appendFileSync(path: unknown, data: string): void\n` +
        `}\n` +
        `declare class URL {\n` +
        `  constructor(input: string, base?: string)\n` +
        `  readonly pathname: string\n` +
        `}\n` +
        `interface ImportMeta { readonly url: string }\n`,
    )
    writeFileSync(
      join(repo, 'tests/backend-overlap.test.ts'),
      `import { appendFileSync } from 'node:fs'\n` +
        `import { test } from 'node:test'\n` +
        `test('backend suite starts while the bundle is still building', () => {\n` +
        // Log BEFORE releasing the fake build: the build polls the marker and would otherwise race
        // build:overlapped/build:done ahead of backend:ran on a slow runner.
        `  appendFileSync(new URL('../.gate-probe/events.log', import.meta.url), 'backend:ran\\n')\n` +
        `  appendFileSync(new URL('../.gate-probe/backend-started', import.meta.url), 'x')\n` +
        `})\n`,
    )
    writeFileSync(
      join(repo, 'tests/bundle-consumer.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { appendFileSync, existsSync } from 'node:fs'\n` +
        `import { test } from 'node:test'\n` +
        `test('build consumer sees the complete bundle', () => {\n` +
        `  const ok = existsSync(new URL('../build/server/server.js', import.meta.url).pathname)\n` +
        `  appendFileSync(new URL('../.gate-probe/events.log', import.meta.url), 'consumer:bundle=' + ok + '\\n')\n` +
        `  assert.equal(ok, true)\n` +
        `})\n`,
    )
    if (failCheck) {
      rmSync(join(repo, 'scripts', failCheck))
      writeFileSync(join(repo, 'scripts', failCheck), `console.log('STUB_FAILURE: ${failCheck}')\nprocess.exit(1)\n`)
    }
    await git('checkout', '-b', 'feat/background-prebuild')
    await git('add', '-A', '.')
    await git('commit', '-m', 'arm background prebuild fixture')
    return join(probeDir, 'events.log')
  }

  test('6. Missing build/: vite prebuild overlaps tsc/static/backend suites; only check-prod-deps + build consumers wait', async (t) => {
    const { repo, git } = await createMiniGateRepo(t)
    const logDir = makeTempDir(t, 'kovo-prebuild-bg-')
    const eventsLog = await armBackgroundPrebuildRepo(repo, git, false)

    const res = await runWorkerGate(repo, [], {
      KOVO_GATE_FULL: '1',
      KOVO_TSC_CACHE_FILE: join(logDir, 'main.tsbuildinfo'),
      KOVO_FAST_TESTS_POOL: undefined,
    })
    assert.equal(res.status, 0, `background-prebuild gate failed:\n${res.stdout}\n${res.stderr}`)
    assert.ok(res.stdout.includes('prebuild (build/ missing; background)'), `expected background prebuild:\n${res.stdout}`)
    assert.ok(
      /fast suites: [1-9]\d* start now, [1-9]\d* build consumer\(s\) wait for the background prebuild/.test(res.stdout),
      `expected a now/late fast-suite split:\n${res.stdout}`,
    )
    assert.ok(res.stdout.includes('PASS: npm run build (background'), `expected build PASS report:\n${res.stdout}`)
    assert.ok(res.stdout.includes('build-consumer suites (after background prebuild)'), `expected late suite run:\n${res.stdout}`)
    const events = readFileSync(eventsLog, 'utf8').trim().split('\n')
    assert.ok(events.includes('build:overlapped'), `a backend suite must run while vite builds: ${events.join(', ')}`)
    const done = events.indexOf('build:done')
    assert.ok(done >= 0 && events.indexOf('backend:ran') < done, `backend suite ran before build finished: ${events.join(', ')}`)
    assert.ok(events.indexOf('prod-deps:bundle=true') > done, `check-prod-deps must run after the build: ${events.join(', ')}`)
    assert.ok(events.indexOf('consumer:bundle=true') > done, `build consumer must see the bundle: ${events.join(', ')}`)
    assert.equal(events.filter(e => e.startsWith('prod-deps:')).length, 1, 'check-prod-deps runs exactly once')
  })

  test('6b. Missing build/: a failing static check fail-fast kills the background prebuild', async (t) => {
    const logDir = makeTempDir(t, 'kovo-prebuild-bg-')
    // Fail-fast while the build hangs: the build is killed, its completion sentinel invalidated, the
    // deferred prod-deps check reported ABORTED, and the build-consumer suite never starts.
    const { repo: failRepo, git: failGit } = await createMiniGateRepo(t)
    const failEvents = await armBackgroundPrebuildRepo(failRepo, failGit, true, 'check-clones.ts')
    const started = Date.now()
    const failRes = await runWorkerGate(failRepo, [], {
      KOVO_GATE_FULL: '1',
      KOVO_GATE_FAILFAST_GRACE_S: '1',
      KOVO_TSC_CACHE_FILE: join(logDir, 'fail.tsbuildinfo'),
      KOVO_FAST_TESTS_POOL: undefined,
    })
    assert.notEqual(failRes.status, 0, 'a failing static check must fail the gate')
    checkPerfBudget({ file: import.meta.filename, name: '6b-missing-build-a-failing-static', ms: Date.now() - started, budgetMs: 45_000 })
    assert.ok(failRes.stderr.includes('prebuild: KILLED'), `expected killed prebuild:\n${failRes.stdout}\n${failRes.stderr}`)
    assert.ok(
      failRes.stderr.includes('ABORTED (fail-fast): production dependency reachability'),
      `deferred prod-deps must be reported ABORTED:\n${failRes.stderr}`,
    )
    assert.equal(existsSync(join(failRepo, 'build/server/server.js')), false, 'killed build must invalidate its sentinel')
    const failLog = readFileSync(failEvents, 'utf8')
    assert.ok(!failLog.includes('consumer:'), `build consumer must not run after fail-fast: ${failLog}`)
    assert.ok(!failLog.includes('prod-deps:'), `deferred prod-deps must not run after fail-fast: ${failLog}`)
  })
  })
})

// Consolidated from tests/r3-09-reach-gate.test.ts.
describe('R3-09 run-scoped state, direct DB writes and reachability ratchets', () => {
  /**
   * R3-09 Fast Guard Suite (`tests/r3-09-reach-gate.test.ts`).
   *
   * Covers:
   *  1. `scripts/check-run-scoped-state.ts` detects undisposed class-field `Map`/`Set` keyed by
   *     `runId`/`assignmentId`, and passes when backed by `runState.mapView(...)` or explicitly disposed.
   *  2. `ExecWorkerRunner` disposes `providerRetryCountsByRun` & `providerRetriesTotalByRun`
   *     automatically via `runState.disposeRun(runId)` AND via `runAllRunDisposers(runId)` fallback.
   *  3. `scripts/check-unwired.ts` production-entrypoint reachability walker reports exact
   *     `reachable` / `testOnly` / `unreachable` counts on synthetic graphs (including dead-to-dead
   *     chains that syntactic checks miss), and `resolveProviderStallNoTokenMs` stays deleted.
   *
   * The live-HEAD walks of check-run-scoped-state, check-direct-db-writes and check-unwired are NOT
   * repeated here: `scripts/worker-gate.sh` runs each as a dedicated phase on the merged tree, and
   * every point assert those walks made (exec-worker-runner.ts / report-export.ts at 0, partition,
   * cycles, keep-unwired, ARCHITECTURE.md citations) is part of the CLI's `ok` verdict.
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

  function makeTmpDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  describe('R3-09 #1: class-field run-scoped Map detection & ExecWorkerRunner disposal', () => {
    test('check-run-scoped-state flags undisposed class-field Maps keyed by runId/assignmentId and passes when disposed or mapView-backed', (t) => {
      const tmpRoot = makeTmpDir(t, 'r309-class-map-')
      mkdirSync(join(tmpRoot, 'src/server'), { recursive: true })

      // 1. Undisposed class-field Maps keyed by runId and assignmentId -> MUST FAIL
      writeFileSync(
        join(tmpRoot, 'src/server/leaky-runner.ts'),
        [
          'export class LeakyRunner {',
          '  private readonly retryCountsByRun = new Map<string, number>()',
          '  private readonly pendingByAssign = new Map<string, string>()',
          '  track(runId: string, assignmentId: string) {',
          '    this.retryCountsByRun.set(runId, 1)',
          '    this.pendingByAssign.set(assignmentId, "busy")',
          '  }',
          '}',
        ].join('\n') + '\n',
      )
      const failed = scanRunScopedState(tmpRoot, { baselinedKeys: [], baselineMax: 0 })
      assert.equal(failed.ok, false, 'undisposed class-field Maps MUST fail check-run-scoped-state')
      assert.deepEqual(
        failed.newViolations.map(v => v.key),
        [
          'src/server/leaky-runner.ts::LeakyRunner.pendingByAssign',
          'src/server/leaky-runner.ts::LeakyRunner.retryCountsByRun',
        ],
      )
      assert.ok(failed.newViolations.every(v => v.scope === 'class-field'))

      // 2. Same class migrated onto runState.mapView(...) + explicit delete -> MUST PASS
      writeFileSync(
        join(tmpRoot, 'src/server/leaky-runner.ts'),
        [
          'export class CleanRunner {',
          '  private readonly retryCountsByRun: Map<string, number>',
          '  private readonly pendingByAssign = new Map<string, string>()',
          '  constructor(runState: { mapView: (k: string) => Map<string, number> }) {',
          '    this.retryCountsByRun = runState.mapView("providerStallRetries")',
          '  }',
          '  track(runId: string, assignmentId: string) {',
          '    this.retryCountsByRun.set(runId, 1)',
          '    this.pendingByAssign.set(assignmentId, "busy")',
          '  }',
          '  cleanup(assignmentId: string) {',
          '    this.pendingByAssign.delete(assignmentId)',
          '  }',
          '}',
        ].join('\n') + '\n',
      )
      const passed = scanRunScopedState(tmpRoot, { baselinedKeys: [], baselineMax: 0 })
      assert.equal(passed.ok, true, `expected PASS after mapView + delete, got: ${JSON.stringify(passed.newViolations)}`)
      assert.equal(passed.newViolations.length, 0)
      assert.equal(passed.unregisteredCount, 0)
    })

    test('per-run retry state lives in RunOrchestrationStateStore and disposes cleanly', () => {
      // Kill-v8 Stage 2 retired the ExecWorkerRunner-owned runState (the v8 worker loop is gone); the shared store stays.
      const sharedRunState = new RunOrchestrationStateStore()
      sharedRunState.ensure('run-r309-a').providerStallRetries = 2
      assert.equal(sharedRunState.get('run-r309-a')?.providerStallRetries, 2)
      sharedRunState.disposeRun('run-r309-a')
      assert.equal(sharedRunState.get('run-r309-a'), undefined)
    })
  })

  describe('R3-09 #5: production-entrypoint reachability walker & dead export removal', () => {
    test('reachability walker classifies reachable, testOnly, and unreachable exports accurately (including dead-to-dead chains)', (t) => {
      const dir = makeTmpDir(t, 'r309-reach-')
      mkdirSync(join(dir, 'src/server'), { recursive: true })
      mkdirSync(join(dir, 'scripts'), { recursive: true })
      mkdirSync(join(dir, 'tests'), { recursive: true })

      // Production entrypoint reaches `liveRoot` -> `liveHelper`
      writeFileSync(join(dir, 'src/server.ts'), "import { liveRoot } from './server/core.ts'\nconsole.log(liveRoot())\n")
      writeFileSync(
        join(dir, 'src/server/core.ts'),
        [
          'export function liveHelper(): number { return 7 }',
          'export function liveRoot(): number { return liveHelper() }',
          'export function testOnlyFn(): number { return 9 }',
          'export function deadInternalHelper(): number { return 11 }',
          'export function deadCaller(): number { return deadInternalHelper() }',
        ].join('\n') + '\n',
      )
      // Dead module importing from another dead module: neither is reachable from any entrypoint!
      writeFileSync(
        join(dir, 'src/server/dead-leaf.ts'),
        'export function deadLeaf(): number { return 1 }\n',
      )
      writeFileSync(
        join(dir, 'src/server/dead-consumer.ts'),
        "import { deadLeaf } from './dead-leaf.ts'\nexport function deadConsumer(): number { return deadLeaf() }\n",
      )
      writeFileSync(
        join(dir, 'tests/core.test.ts'),
        "import { testOnlyFn } from '../src/server/core.ts'\nconsole.log(testOnlyFn())\n",
      )

      const baselinePath = join(dir, 'scripts/unwired-baseline.json')
      writeFileSync(
        baselinePath,
        JSON.stringify({
          version: 1,
          allowedCycles: [],
          keepUnwired: [],
          baselinedExports: [
            'src/server/core.ts::deadCaller',
            'src/server/core.ts::testOnlyFn',
            'src/server/dead-consumer.ts::deadConsumer',
            // Orphan-chain closure: deadConsumer's import does not wire deadLeaf, so the chain is baselined whole.
            'src/server/dead-leaf.ts::deadLeaf',
          ],
        }),
      )

      const res = runUnwiredCheck({ rootDir: dir, baselinePath, now: '2026-11-26' })
      assert.equal(res.ok, true, `expected baseline PASS: ${JSON.stringify(res)}`)
      assert.equal(res.reachability.entrypoints, 1)
      assert.equal(res.reachability.reachable, 2, 'only liveRoot and liveHelper are reachable from src/server.ts')
      assert.deepEqual(res.reachability.testOnlyKeys, ['src/server/core.ts::testOnlyFn'])
      assert.deepEqual(res.reachability.unreachableKeys, [
        'src/server/core.ts::deadCaller',
        'src/server/core.ts::deadInternalHelper',
        'src/server/dead-consumer.ts::deadConsumer',
        'src/server/dead-leaf.ts::deadLeaf',
      ])
      assert.equal(
        res.reachability.reachable + res.reachability.testOnly + res.reachability.unreachable,
        res.totalServerValueExports,
        'reachability partition must sum exactly to totalServerValueExports',
      )
    })

    test('resolveProviderStallNoTokenMs stays deleted from exec-dispatch.ts', () => {
      const dispatchSrc = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/exec-dispatch.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
      assert.equal(
        dispatchSrc.includes('resolveProviderStallNoTokenMs'),
        false,
        'resolveProviderStallNoTokenMs must be deleted from src/server/exec-dispatch.ts',
      )
    })
  })
})
