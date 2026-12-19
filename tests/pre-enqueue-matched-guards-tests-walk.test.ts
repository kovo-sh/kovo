/**
 * Pre-enqueue matched guards over `tests/` walks: a guard that walks a directory is matched when a branch adds,
 * edits or deletes a file below its walk root, the `tests/` tree and its fixture subtrees included
 * (scripts/lib/pre-enqueue-matched-guards.mts over the repo-guard scan's precise `directory` edges). The fixture is a
 * git repository, as the gate's checkout is: an untracked walk root would keep its guard always-on instead.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { matchedGuardTests } from '../scripts/lib/pre-enqueue-matched-guards.mts'
import { importGraphSession } from '../scripts/lib/test-impact.ts'

const HEAD =
  "import { readdirSync, readFileSync } from 'node:fs'\nimport { join } from 'node:path'\n" +
  "import test from 'node:test'\n" +
  'function walk(dir: string, out: string[] = []): string[] {\n' +
  '  for (const e of readdirSync(dir, { withFileTypes: true })) {\n' +
  '    const abs = join(dir, e.name)\n' +
  '    if (e.isDirectory()) walk(abs, out)\n' +
  '    else out.push(abs)\n' +
  '  }\n' +
  '  return out\n' +
  '}\n'
/** A guard walking `root` (an expression over `import.meta.dirname`) and reading every file below it. */
const walker = (root: string) =>
  `${HEAD}test('walk', () => { for (const f of walk(${root})) readFileSync(f, 'utf8') })\n`

const TESTS_WALKER = 'tests/tests-walker.test.ts'
const FIXTURE_WALKER = 'tests/fixture-walker.test.ts'

function walkRepo(t: TestContext): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-matched-tests-walk-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  process.env.KOVO_CACHE_DIR = join(root, '.cache') // the repo-guard cache stays inside the fixture
  const files: Record<string, string> = {
    '.gitignore': '.cache/\n',
    'src/a.ts': 'export const a = 1\n',
    // The walk root built like a repo guard's: the repo root from `import.meta.dirname`, then `tests`.
    [TESTS_WALKER]: walker("join(join(import.meta.dirname, '..'), 'tests')"),
    [FIXTURE_WALKER]: walker("join(import.meta.dirname, 'fixtures', 'cases')"),
    'tests/fixtures/cases/one.json': '{}\n',
    'tests/existing.test.ts': "import test from 'node:test'\ntest('x', () => {})\n",
  }
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q')
  git('add', '-A')
  git('commit', '-qm', 'fixture')
  return root
}

const pick = (root: string, changed: string[]) =>
  matchedGuardTests(root, { changed, mainChanged: [] }, new Set(), importGraphSession()).tests

describe('matched guards: directory walks below tests/', () => {
  test('a branch adding or editing a test file selects the guard walking tests/', t => {
    const root = walkRepo(t)
    writeFileSync(join(root, 'tests/added.test.ts'), "import test from 'node:test'\n")
    assert.deepEqual(pick(root, ['tests/added.test.ts']), [TESTS_WALKER])
    assert.deepEqual(pick(root, ['tests/existing.test.ts']), [TESTS_WALKER])
    assert.ok(
      !pick(root, ['tests/added.test.ts']).includes(FIXTURE_WALKER),
      'a test file beside the fixture tree is not below its walk root',
    )
  })

  test('a branch adding, editing or deleting a fixture file selects every guard walking an ancestor of it', t => {
    const root = walkRepo(t)
    writeFileSync(join(root, 'tests/fixtures/cases/two.json'), '{}\n')
    const both = [FIXTURE_WALKER, TESTS_WALKER]
    assert.deepEqual(pick(root, ['tests/fixtures/cases/two.json']), both, 'added')
    assert.deepEqual(pick(root, ['tests/fixtures/cases/one.json']), both, 'edited')
    rmSync(join(root, 'tests/fixtures/cases/one.json'))
    assert.deepEqual(pick(root, ['tests/fixtures/cases/one.json']), both, 'deleted')
  })

  test('a src-only branch selects no guard that walks only tests/', t => {
    const root = walkRepo(t)
    const src = pick(root, ['src/a.ts'])
    assert.ok(
      !src.includes(TESTS_WALKER),
      'a change outside tests/ is not below the tests/ walk root',
    )
    assert.ok(!src.includes(FIXTURE_WALKER), 'nor below the fixture walk root')
    assert.deepEqual(src, [])
  })
})
