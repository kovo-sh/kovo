/**
 * Fast-test suites never append to the operator's merge-train ledgers (real process).
 *
 * The actual `scripts/run-fast-tests.sh` runs a one-case fixture suite that records a dispatch rejection through the
 * production ledger writer (`recordDispatchRejection`, `$KOVO_GATE_STATE_DIR || ~/.config/kovo`). The runner's env
 * is an operator shell with no state env exported, so the default gate dir is `$HOME/.config/kovo` under a fixture
 * HOME. Both runner paths (scoped `--files` and the suite pool) must leave that dir untouched; the fixture proves its
 * record landed in a sandboxed gate dir so the guard is not vacuous.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Records one rejection via the production writer, then reports the gate dir it resolved. */
function fixtureSuite(reportPath: string): string {
  const lib = JSON.stringify(
    pathToFileURL(join(REPO_ROOT, 'scripts/lib/dispatch-rejections.mts')).href,
  )
  const ledger = JSON.stringify(
    pathToFileURL(join(REPO_ROOT, 'scripts/lib/post-merge-review-ledger.mts')).href,
  )
  return `import { writeFileSync } from 'node:fs'
import { test } from 'node:test'
import { recordDispatchRejection } from ${lib}
import { resolveStateDir } from ${ledger}

test('suite records a dispatch rejection', () => {
  recordDispatchRejection(
    { streams: ['rejected-repair'], reason: 'usage', ruleIds: [], message: 'fixture', promptFiles: [], argv: [] },
    { env: process.env, cwd: process.cwd(), stderr: { write: () => true }, now: () => new Date() },
  )
  writeFileSync(${JSON.stringify(reportPath)}, JSON.stringify({ gateDir: resolveStateDir(process.env) }))
})
`
}

function runRunner(t: TestContext, args: (testsDir: string, file: string) => string[]): void {
  const home = tempDir(t, 'kgl-home-')
  const tmp = tempDir(t, 'kgl-tmp-')
  const realGate = join(home, '.config', 'kovo')
  const testsDir = join(tmp, 'suite')
  mkdirSync(testsDir)
  const report = join(tmp, 'report.json')
  const file = join(testsDir, 'gate-ledger-probe.test.ts')
  writeFileSync(file, fixtureSuite(report))
  const run = spawnSync('bash', ['scripts/run-fast-tests.sh', ...args(testsDir, file)], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      HOME: home,
      TMPDIR: tmp,
      KOVO_TMPDIR: tmp,
      KOVO_FAST_TEST_COMPILE_CACHE: '0',
      KOVO_FAST_TEST_TIMINGS: join(tmp, 'timings.json'),
      KOVO_NO_FLAKE_RETRY: '1',
      KOVO_AFFECTED_FIRST: '0',
    },
    timeout: 30_000,
  })
  assert.equal(run.status, 0, `runner failed:\n${run.stdout}\n${run.stderr}`)
  const { gateDir } = JSON.parse(readFileSync(report, 'utf8')) as { gateDir: string }
  assert.notEqual(resolve(gateDir), realGate, 'suite resolved the default gate state dir')
  assert.equal(
    existsSync(join(realGate, 'dispatch-rejections.jsonl')),
    false,
    'suite appended to the real dispatch-rejections ledger',
  )
}

describe('run-fast-tests.sh suite children get a sandboxed KOVO_GATE_STATE_DIR', () => {
  test('scoped --files mode', (t: TestContext) => {
    runRunner(t, (_dir, file) => ['--files', file, '--file-timeout-sec', '20'])
  })

  test('suite pool mode', (t: TestContext) => {
    runRunner(t, dir => ['--suites-only', '--tests-dir', dir, '--jobs', '1', '--json'])
  })
})
