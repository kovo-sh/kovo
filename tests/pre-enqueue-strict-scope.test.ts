/**
 * Pre-enqueue and the worker self-check run the merge gate's strict-scope phase (scripts/lib/gate-strict-scope.sh:
 * check-strict-scope.ts + check-no-new-mjs.mts), so a branch adding a new `scripts/*.mjs` bounces to its owner before
 * the merge gate rejects it in a batch. Real process: the real pre-enqueue check (scratch worktree of the merged tree)
 * and the real self-check CLI launch the REAL gate-strict-scope.sh standalone entry, whose check-no-new-mjs.mts runs
 * the REAL checker (`--root` = the fixture checkout) over a temp git repo. The fixture's worker-gate.sh answers only
 * the two print modes pre-enqueue reads (an empty static registry; a plan whose `runStrictScope` is
 * $FIXTURE_RUN_STRICT_SCOPE), and its check-strict-scope.ts is a passing stub (the tsc lanes are not under test).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runPreEnqueueCheck } from '../scripts/lib/pre-enqueue-check.mts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SELF_CHECK_CLI = join(REPO, 'scripts/lib/pre-enqueue-static-ratchets.mts')
const NEW_MJS_ROW = /FAIL \[check-no-new-mjs\] scripts\/pool-test\.mjs: new \.mjs file/

const GATE_STUB = `case "$1" in
  --print-static-checks) exit 0 ;;
  --print-plan) printf '{"mode":"graph","reason":"fixture","fastTestMode":"scoped","runStrictScope":%s}\\n' \\
    "\${FIXTURE_RUN_STRICT_SCOPE:-true}" ;;
  *) echo "fixture worker-gate.sh: unexpected $*" >&2; exit 2 ;;
esac
`
const NO_NEW_MJS_WRAPPER = `import { spawnSync } from 'node:child_process'
const r = spawnSync(process.execPath, [${JSON.stringify(join(REPO, 'scripts/check-no-new-mjs.mts'))}, '--root', process.cwd()], { stdio: 'inherit' })
process.exit(r.status ?? 1)
`
const BASELINE = {
  version: 1,
  generator: 'fixture',
  description: 'fixture',
  files: [],
}

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pre-enqueue-strict-scope-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args], {
      cwd: repo,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (files: Record<string, string>) => {
    for (const [p, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, p)), { recursive: true })
      writeFileSync(join(repo, p), body)
    }
  }
  const commit = (files: Record<string, string>) => {
    write(files)
    git('add', '-A')
    git('commit', '-qm', Object.keys(files).join(' '))
  }
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  git('init', '-q', '-b', 'main')
  copyFileSync(
    join(REPO, 'scripts/lib/gate-strict-scope.sh'),
    join(repo, 'scripts/lib/gate-strict-scope.sh'),
  )
  commit({
    'tsconfig.strict.json': '{}\n',
    'tsconfig.scripts.json': '{}\n',
    'scripts/worker-gate.sh': GATE_STUB,
    'scripts/check-strict-scope.ts': "console.log('strict-scope: PASS (fixture stub)')\n",
    'scripts/check-no-new-mjs.mts': NO_NEW_MJS_WRAPPER,
    'scripts/mjs-legacy-baseline.json': `${JSON.stringify(BASELINE, null, 2)}\n`,
  })
  // Host seed caches stay inside the fixture; the memo never answers from another run.
  const env = {
    ...process.env,
    KOVO_PRE_ENQUEUE_STATIC_CHECKS: '1',
    KOVO_GATE_NO_MEMO: '1',
    KOVO_STRICT_CACHE_FILE: join(dir, 'cache/strict.tsbuildinfo'),
    KOVO_STRICT_SCRIPTS_CACHE_FILE: join(dir, 'cache/strict-scripts.tsbuildinfo'),
  }
  const branch = (name: string, files: Record<string, string>) => {
    git('checkout', '-qb', name, 'main')
    commit(files)
    git('checkout', '-q', 'main')
  }
  const preEnqueue = (name: string, extra: Record<string, string> = {}) =>
    runPreEnqueueCheck(
      { repoRoot: repo, branch: name, sha: '', skip: false, tests: [] },
      { env: { ...env, ...extra } },
    )
  return { repo, env, write, branch, preEnqueue }
}

test('pre-enqueue fails a branch adding a new scripts/*.mjs in the strict-scope phase', t => {
  const f = fixture(t)
  f.branch('adds-mjs', { 'scripts/pool-test.mjs': 'export {}\n' })
  const r = f.preEnqueue('adds-mjs')
  assert.equal(r.ok, false, JSON.stringify(r))
  assert.ok(!r.ok && 'reason' in r)
  assert.equal(r.reason, 'static', JSON.stringify(r))
  assert.match(r.firstError, /^scoped strict typecheck ratchet .*: FAIL \[check-no-new-mjs\]/)
  assert.match(r.firstError, NEW_MJS_ROW)
  assert.match(r.detail, /\(bash scripts\/lib\/gate-strict-scope\.sh\)/)
})

test('its clean twin (.mts) passes, and a plan that skips strict-scope skips it like the gate', t => {
  const f = fixture(t)
  f.branch('adds-mts', { 'scripts/pool-test.mts': 'export {}\n' })
  const clean = f.preEnqueue('adds-mts')
  assert.equal(clean.ok, true, JSON.stringify(clean))
  assert.ok(!('skipped' in clean), JSON.stringify(clean))
  f.branch('adds-mjs', { 'scripts/pool-test.mjs': 'export {}\n' })
  const skipped = f.preEnqueue('adds-mjs', { FIXTURE_RUN_STRICT_SCOPE: 'false' })
  assert.equal(skipped.ok, true, JSON.stringify(skipped))
})

test('the worker self-check CLI fails an untracked new scripts/*.mjs before it is committed', t => {
  const f = fixture(t)
  const selfCheck = () =>
    spawnSync(process.execPath, [SELF_CHECK_CLI, '--root', f.repo, '--base', 'main'], {
      cwd: f.repo,
      env: f.env,
      encoding: 'utf8',
    })
  const pass = selfCheck()
  assert.equal(pass.status, 0, pass.stdout + pass.stderr)
  assert.match(pass.stdout, /static ratchets: PASS \(1 run;/)
  f.write({ 'scripts/pool-test.mjs': 'export {}\n' })
  const fail = selfCheck()
  assert.equal(fail.status, 1, fail.stdout + fail.stderr)
  assert.match(fail.stdout, NEW_MJS_ROW)
})
