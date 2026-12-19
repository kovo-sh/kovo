/**
 * Worker-preflight affected-suite selection (`scripts/lib/preflight-test-select.ts`) and its wiring into
 * `scripts/worker-gate.sh --preflight`.
 *
 *   1. The CLI (real process) ranks a fixture repo's fast tests by reverse-import distance. It selects exactly the
 *      concrete impact closure (direct, then transitive importers) and never an unaffected one; a directory walker
 *      is counted as an indirect observer and left to the merge gate.
 *   2. The wall-clock budget defers the farthest suites with telemetry and always keeps changed tests (hop 0).
 *   3. On the real repo, a kernel-file diff (which the authoritative selector widens to FULL) stays budget-bounded
 *      and keeps its direct kernel suite.
 *   4. `worker-gate.sh --preflight` (real process, hermetic git repo, stubbed checks) plans the same selection and
 *      launches the fast-suite runner on it. Build consumers are deferred, a failing suite fails preflight, and
 *      `KOVO_PREFLIGHT_SKIP_TESTS=1` opts out.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { selectPreflightTests } from '../scripts/lib/preflight-test-select.ts'
import { computeImpactedTests } from '../scripts/lib/test-impact.ts'
import { shipGateTscHelper, writeStubTypescript } from './helpers/gate-tsc-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SELECTOR = join(REPO_ROOT, 'scripts/lib/preflight-test-select.ts')
const FIXED_ENV = {
  ...process.env,
  KOVO_FAST_TEST_TIMINGS: 'off',
  KOVO_PREFLIGHT_TEST_BUDGET_MS: '',
}

function tempRepo(t: TestContext, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'preflight-select-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

const GRAPH_FIXTURE: Record<string, string> = {
  'src/a.ts': 'export const a = 1\n',
  'src/b.ts': "import { a } from './a.ts'\nexport const b = a + 1\n",
  'src/c.ts': 'export const c = 3\n',
  'tests/a.test.ts': "import { a } from '../src/a.ts'\nvoid a\n",
  'tests/b.test.ts': "import { b } from '../src/b.ts'\nvoid b\n",
  'tests/c.test.ts': "import { c } from '../src/c.ts'\nvoid c\n",
  'tests/ui-a.test.ts': "import { a } from '../src/a.ts'\nvoid a\n",
  'tests/walk.test.ts':
    "import { join } from 'node:path'\nexport const dir = join(process.cwd(), 'src')\n",
  'scripts/fast-test-timings.json': JSON.stringify({
    version: 1,
    files: { 'tests/b.test.ts': 4000 },
  }),
}

function runSelector(root: string, args: string[]) {
  const r = spawnSync(process.execPath, [SELECTOR, '--root', root, ...args], {
    encoding: 'utf8',
    env: FIXED_ENV,
  })
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as ReturnType<typeof selectPreflightTests>
}

test('CLI selects exactly the affected fast tests, nearest first, and never an unaffected one', t => {
  const root = tempRepo(t, GRAPH_FIXTURE)
  const sel = runSelector(root, ['--changed', 'src/a.ts', '--jobs', '2'])
  assert.equal(sel.mode, 'scoped', sel.reason)
  assert.deepEqual(sel.selectedTests, ['tests/a.test.ts', 'tests/ui-a.test.ts', 'tests/b.test.ts'])
  assert.deepEqual(sel.hopsByTest, {
    'tests/a.test.ts': 1,
    'tests/ui-a.test.ts': 1,
    'tests/b.test.ts': 2,
  })
  assert.deepEqual(sel.deferredTests, [])
  assert.equal(sel.fastTestCount, 5)
  assert.match(
    sel.reason,
    /^preflight-affected: 3\/3 affected fast tests selected \(hops<=2\), 0 deferred.*; 1 indirect/,
  )

  const leaf = runSelector(root, ['--changed', 'src/c.ts', '--jobs', '2'])
  assert.deepEqual(leaf.selectedTests, ['tests/c.test.ts'])

  const none = runSelector(root, ['--changed', 'docs/unrelated.md'])
  assert.equal(none.mode, 'skip')
  assert.deepEqual(none.selectedTests, [])

  const usage = spawnSync(process.execPath, [SELECTOR, '--root', root], {
    encoding: 'utf8',
    env: FIXED_ENV,
  })
  assert.equal(usage.status, 2)
})

test('budget defers the farthest suites with telemetry and always keeps changed tests (hop 0)', t => {
  const root = tempRepo(t, GRAPH_FIXTURE)
  // Unknown suites cost the p90 estimate (4000ms here): a 12s budget at 1 job holds hop 0 plus two hop-1 suites.
  const sel = runSelector(root, [
    '--changed',
    'src/a.ts,tests/c.test.ts',
    '--jobs',
    '1',
    '--budget-ms',
    '12000',
  ])
  assert.equal(sel.mode, 'scoped')
  assert.deepEqual(sel.selectedTests, ['tests/c.test.ts', 'tests/a.test.ts', 'tests/ui-a.test.ts'])
  assert.deepEqual(sel.deferredTests, ['tests/b.test.ts'])
  assert.match(
    sel.reason,
    /3\/4 affected fast tests selected \(hops<=1\), 1 deferred to the merge gate/,
  )

  const tiny = runSelector(root, [
    '--changed',
    'tests/c.test.ts',
    '--jobs',
    '1',
    '--budget-ms',
    '1',
  ])
  assert.deepEqual(tiny.selectedTests, ['tests/c.test.ts'], 'a changed fast test is never deferred')
})

test('an unresolvable code import makes only its file opaque: the rest of the closure is still ranked', t => {
  const root = tempRepo(t, {
    ...GRAPH_FIXTURE,
    'tests/broken.test.ts': "import { x } from './missing.ts'\nvoid x\n",
  })
  // The merge gate runs the opaque file's reverse reach always-on; preflight stays advisory and ranks the rest.
  const sel = runSelector(root, ['--changed', 'src/a.ts'])
  assert.notEqual(sel.mode, 'error', sel.reason)
  for (const f of ['tests/a.test.ts', 'tests/b.test.ts'])
    assert.ok([...sel.selectedTests, ...sel.deferredTests].includes(f), `${f}: ${sel.reason}`)
})

test('real repo: a kernel diff that widens the merge gate to FULL stays budget-bounded in preflight', () => {
  // A module the fact-graph suite imports directly (hop 1): hop-1 suites outrank every hop-2 suite, so the
  // assertion below cannot be displaced by unrelated suites added at hop 2 (ties there break by path).
  const changed = ['src/server/kernel/fact-graph/text-codecs.ts']
  assert.equal(
    computeImpactedTests(REPO_ROOT, changed).mode,
    'full',
    'authoritative selector fails closed on kernel files',
  )
  const sel = selectPreflightTests(REPO_ROOT, changed, {
    budgetMs: 45_000,
    jobs: 4,
    expectedMs: () => 1000,
  })
  assert.equal(sel.mode, 'scoped', sel.reason)
  assert.ok(
    (sel.hopsByTest['tests/kernel-fact-graph.test.ts'] ?? 99) <= 1,
    JSON.stringify(sel.hopsByTest['tests/kernel-fact-graph.test.ts']),
  )
  // Nearest first: the fact-graph suite is selected, or deferred only behind equally near suites (budget edge), never
  // behind a farther one. Ties at one distance fill by name, so a new near suite may legitimately take its slot.
  const kfgHops = sel.hopsByTest['tests/kernel-fact-graph.test.ts']!
  assert.ok(
    sel.selectedTests.includes('tests/kernel-fact-graph.test.ts') ||
      sel.selectedTests.every(t => sel.hopsByTest[t]! <= kfgHops),
    'a farther suite was selected ahead of the fact-graph suite',
  )
  assert.ok(
    sel.selectedTests.length <= 180,
    `45s @ 4 jobs of 1s suites fits <= 180, got ${sel.selectedTests.length}`,
  )
  assert.ok(
    sel.selectedTests.length < sel.fastTestCount / 4,
    `no over-expansion: ${sel.selectedTests.length}/${sel.fastTestCount}`,
  )
  assert.equal(
    sel.selectedTests.length + sel.deferredTests.length,
    Object.keys(sel.hopsByTest).length,
  )

  const self = selectPreflightTests(REPO_ROOT, ['scripts/lib/preflight-test-select.ts'], {
    budgetMs: 45_000,
    jobs: 4,
    expectedMs: () => 1000,
  })
  assert.equal(self.hopsByTest['tests/preflight-test-select.test.ts'], 1)
})

// ------------------------------------------------------------------------------------------------
// worker-gate.sh --preflight (real process, hermetic git repo)
// ------------------------------------------------------------------------------------------------

function staticCheckScripts(): string[] {
  const spec = execFileSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  })
  const scripts = new Set(['scripts/check-unwired.ts', 'scripts/check-prod-deps.ts'])
  for (const line of spec.split('\n'))
    for (const field of line.split('\t'))
      if (/^scripts\/\S+\.(?:[cm]?ts|mjs)$/.test(field)) scripts.add(field)
  return [...scripts]
}

function createGateRepo(t: TestContext): string {
  const repo = tempRepo(t, {
    ...GRAPH_FIXTURE,
    '.gitignore': '/.kovo/\n/node_modules/\n',
    'package.json': JSON.stringify({ name: 'preflight-gate', private: true, type: 'module' }),
  })
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  shipGateTscHelper(repo)
  writeStubTypescript(join(repo, 'node_modules'))
  const gate = 'scripts/worker-gate.sh'
  copyFileSync(join(REPO_ROOT, gate), join(repo, gate))
  // The gate imports these entry points from the fixture. Node resolves their dependencies from the checkout.
  for (const rel of ['scripts/lib/preflight-test-select.ts', 'scripts/lib/test-impact.ts']) {
    symlinkSync(join(REPO_ROOT, rel), join(repo, rel))
  }
  for (const rel of staticCheckScripts()) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), `console.log('PASS: ${rel}')\n`)
  }
  // Stub runner: answers the --check-only inventory, records real runs, and fails on demand.
  writeFileSync(
    join(repo, 'scripts/run-fast-tests.sh'),
    '#!/usr/bin/env bash\nfiles=(); prev=""\n' +
      'for a in "$@"; do [[ "$prev" == "--file" ]] && files+=("\\"$a\\""); prev="$a"; done\n' +
      'if [[ " $* " == *" --check-only "* ]]; then (IFS=,; echo "{\\"ok\\":true,\\"selectedFiles\\":[${files[*]}]}"); exit 0; fi\n' +
      'echo "$*" >"${FAST_ARGS_FILE:?}"\necho "STUB_FAST_SUITES_RAN"\nexit "${STUB_FAST_RC:-0}"\n',
  )
  chmodSync(join(repo, 'scripts/run-fast-tests.sh'), 0o755)
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, stdio: ['ignore', 'pipe', 'pipe'] })
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'preflight@example.invalid')
  git('config', 'user.name', 'Preflight Tester')
  git('config', 'commit.gpgsign', 'false')
  git('add', '.')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'work')
  writeFileSync(join(repo, 'src/a.ts'), 'export const a = 2\n')
  git('commit', '-qam', 'change a')
  return repo
}

function runGate(repo: string, args: string[], env: Record<string, string> = {}) {
  const fullEnv: NodeJS.ProcessEnv = {
    ...FIXED_ENV,
    KOVO_GATE_SLICED: '1',
    KOVO_TSC_INCREMENTAL: '0',
    KOVO_FAST_TEST_JOBS: '2',
    KOVO_GATE_SHARD_NODES: '0',
    ...env,
  }
  for (const k of [
    'KOVO_GATE_FULL',
    'KOVO_GATE_BASE_REF',
    'KOVO_CONTRACT_BASE',
    'KOVO_PREFLIGHT_SKIP_TESTS',
  ])
    if (!(k in env)) delete fullEnv[k]
  const r = spawnSync('bash', ['scripts/worker-gate.sh', ...args], {
    cwd: repo,
    env: fullEnv,
    encoding: 'utf8',
    timeout: 60_000,
  })
  return { status: r.status, out: `${r.stdout}\n${r.stderr}`, stdout: r.stdout }
}

test('worker-gate.sh --preflight plans and runs the affected suites, defers build consumers, and fails on a red suite', t => {
  const repo = createGateRepo(t)
  const argsFile = join(repo, '.kovo-fast-args')

  const planned = runGate(repo, ['--preflight', '--print-plan'])
  assert.equal(planned.status, 0, planned.out)
  const plan = JSON.parse(planned.stdout) as {
    preflight?: ReturnType<typeof selectPreflightTests>
  }
  assert.equal(plan.preflight?.mode, 'scoped', planned.out)
  assert.deepEqual(plan.preflight?.selectedTests, [
    'tests/a.test.ts',
    'tests/ui-a.test.ts',
    'tests/b.test.ts',
  ])
  assert.equal(plan.preflight?.jobs, 2)
  const plain = JSON.parse(runGate(repo, ['--print-plan']).stdout) as {
    preflight?: unknown
    fastTestMode: string
  }
  assert.equal(plain.preflight, undefined, 'the merge-gate plan is unchanged')
  assert.equal(plain.fastTestMode, 'full')

  const pass = runGate(repo, ['--preflight'], { FAST_ARGS_FILE: argsFile })
  assert.equal(pass.status, 0, pass.out)
  assert.match(pass.out, /PREFLIGHT_TESTS=scoped run=2 deferred=1 \(budget 0, build-consumer 1\)/)
  assert.match(pass.out, /STUB_FAST_SUITES_RAN/)
  assert.match(pass.out, /worker-gate: PREFLIGHT PASS/)
  assert.equal(
    readFileSync(argsFile, 'utf8').trim(),
    '--suites-only --quarantine tests/QUARANTINE.json --file tests/a.test.ts --file tests/b.test.ts',
  )

  rmSync(argsFile)
  const red = runGate(repo, ['--preflight'], { FAST_ARGS_FILE: argsFile, STUB_FAST_RC: '1' })
  assert.equal(red.status, 1, red.out)
  assert.match(red.out, /FAILED: fast behavioral suites/)
  assert.match(red.out, /worker-gate: PREFLIGHT FAIL/)

  rmSync(argsFile)
  const optOut = runGate(repo, ['--preflight'], {
    FAST_ARGS_FILE: argsFile,
    KOVO_PREFLIGHT_SKIP_TESTS: '1',
  })
  assert.equal(optOut.status, 0, optOut.out)
  assert.match(optOut.out, /fast-tests: SKIPPED \(--preflight: KOVO_PREFLIGHT_SKIP_TESTS=1/)
  assert.equal(existsSync(argsFile), false, 'opt-out never starts the fast-suite runner')
})
