/**
 * Pre-enqueue observer edges are dependencies, and build consumers are never deferred (fixture repos):
 *   1. a guard whose spawned checker walks a directory (the guard scan's precise `directory` edge) is matched when a
 *      file below that directory changes, by containment; a guard whose walk root is unresolved matches any change;
 *   2. a suite naming a changed `.sh` by path is a direct observer: selected outside the budget (real CLI process);
 *   3. a suite whose text names the server bundle path as a fixture string is selected, never deferred.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { matchedGuardTests } from '../scripts/lib/pre-enqueue-matched-guards.mts'
import { selectPreEnqueueScope } from '../scripts/lib/pre-enqueue-test-scope.mts'
import type { PreflightTestSelection } from '../scripts/lib/preflight-test-select.ts'
import { importGraphSession } from '../scripts/lib/test-impact.ts'

// Joined at runtime: a literal bundle path would make THIS test opaque to the real repo graph (test-impact-graph).
const BUNDLE_PATH = ['build', 'server', 'server.js'].join('/')
const SELECTOR = join(import.meta.dirname, '..', 'scripts/lib/preflight-test-select.ts')
const ROOT_DECL = "const ROOT = join(import.meta.dirname, '..')\n"
const SPAWN_HEAD =
  "import { spawnSync } from 'node:child_process'\nimport { join } from 'node:path'\nimport { test } from 'node:test'\n" +
  ROOT_DECL
const spawnsChecker = (script: string, arg = '') =>
  SPAWN_HEAD +
  `test('check', () => { spawnSync(process.execPath, [join(ROOT, '${script}')${arg && `, '${arg}'`}], { cwd: ROOT }) })\n`

/** A temp git work tree (the versioned view a directory edge needs) with a sandboxed repo-guard cache. */
function fixtureRepo(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-observer-edges-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const init = spawnSync('git', ['init', '-q', root], { encoding: 'utf8' })
  assert.equal(init.status, 0, init.stderr)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  process.env.KOVO_CACHE_DIR = join(root, '.cache') // the repo-guard cache stays inside the fixture
  process.env.KOVO_FAST_TEST_JOBS = '2'
  process.env.KOVO_FAST_TEST_TIMINGS = 'off'
  return root
}

test('a directory-walking guard is matched by a change below its walk root; an unresolved walk root matches any change', t => {
  const root = fixtureRepo(t, {
    '.gitignore': '/.cache/\n',
    'src/rules/a.ts': 'export const a = 1\n',
    'src/other.ts': 'export const o = 1\n',
    'scripts/check-rules.mts':
      "import { readdirSync } from 'node:fs'\nreaddirSync('src/rules', { recursive: true })\n",
    'scripts/check-dyn.mts':
      "import { readdirSync } from 'node:fs'\nreaddirSync(process.argv[2]!, { recursive: true })\n",
    'tests/rules-guard.test.ts': spawnsChecker('scripts/check-rules.mts'),
    'tests/dyn-guard.test.ts': spawnsChecker('scripts/check-dyn.mts', 'x'),
  })
  const pick = (changed: string[]) =>
    matchedGuardTests(root, { changed, mainChanged: [] }, new Set(), importGraphSession()).tests
  assert.deepEqual(pick(['src/rules/b.ts']), [
    'tests/dyn-guard.test.ts',
    'tests/rules-guard.test.ts',
  ])
  assert.deepEqual(pick(['src/rules/a.ts']), [
    'tests/dyn-guard.test.ts',
    'tests/rules-guard.test.ts',
  ])
  assert.deepEqual(
    pick(['src/other.ts']),
    ['tests/dyn-guard.test.ts'],
    'containment only: a sibling of the walk root is outside it; the unresolved walk has unknown reach',
  )
  assert.deepEqual(
    pick(['src/rules-extra.ts']),
    ['tests/dyn-guard.test.ts'],
    'a name prefix is no containment',
  )
  assert.deepEqual(
    matchedGuardTests(
      root,
      { changed: [], mainChanged: ['src/other.ts'] },
      new Set(),
      importGraphSession(),
    ).tests,
    [],
    'a main-side subject change is no branch change',
  )
})

test('a suite naming a changed .sh by path is selected outside the budget (real CLI)', t => {
  const root = fixtureRepo(t, {
    'scripts/run.sh': 'echo ok\n',
    'src/util.ts': 'export const util = 1\n',
    'tests/run-sh.test.ts':
      "import { spawnSync } from 'node:child_process'\nimport { test } from 'node:test'\n" +
      "test('sh', () => { spawnSync('bash', ['scripts/run.sh']) })\n",
    'tests/util.test.ts': "import { util } from '../src/util.ts'\nvoid util\n",
    'scripts/fast-test-timings.json': JSON.stringify({
      version: 1,
      files: { 'tests/run-sh.test.ts': 5000, 'tests/util.test.ts': 5000 },
    }),
  })
  const r = spawnSync(
    process.execPath,
    [
      SELECTOR,
      '--root',
      root,
      '--changed',
      'scripts/run.sh,src/util.ts',
      '--jobs',
      '1',
      '--budget-ms',
      '1',
    ],
    { encoding: 'utf8', env: { ...process.env, KOVO_FAST_TEST_TIMINGS: 'off' } },
  )
  assert.equal(r.status, 0, r.stderr)
  const sel = JSON.parse(r.stdout) as PreflightTestSelection
  assert.equal(sel.mode, 'scoped', sel.reason)
  assert.deepEqual(
    sel.selectedTests,
    ['tests/run-sh.test.ts'],
    'the direct path observer is unbudgeted',
  )
  assert.deepEqual(
    sel.deferredTests,
    ['tests/util.test.ts'],
    'a hop-1 importer still fills the budget',
  )
  assert.equal(sel.hopsByTest['tests/run-sh.test.ts'], 1)
})

test('a suite naming the server bundle path as a fixture string is selected, never deferred', t => {
  const root = fixtureRepo(t, {
    '.gitignore': '/.cache/\n',
    'src/m.ts': 'export const m = 1\n',
    'tests/fixture-string.test.ts': `import { m } from '../src/m.ts'\nexport const fixture = ['${BUNDLE_PATH}', m]\n`,
  })
  const scope = selectPreEnqueueScope(root, { changed: ['src/m.ts'], mainChanged: [] }, process.env)
  assert.deepEqual(scope.tests, ['tests/fixture-string.test.ts'], scope.selection)
  assert.equal(
    'deferred' in scope,
    false,
    'no build-consumer deferral: the tree check builds instead',
  )
  assert.match(scope.selection, /^scoped: preflight-affected: 1\/1 /)
})
