/**
 * Repo-wide guard derivation (`scripts/lib/test-impact-repo-guards.mts`): fixture tests written into a temp git repo
 * (root walk, repo-wide checker spawn, helper-routed root walk and git-ignored build walk stay guards; a sub-directory
 * walk, a spawned sub-directory checker loading an npm package, an own-fixture reader, a temp-fixture spawn and an
 * in-repo `mkdtempSync` scratch dir do not), the precise directory edge's add / modify / delete selection through
 * the real selector, the per-host content-hash cache (`$KOVO_CACHE_DIR`, sandboxed per test; shared across trees,
 * cold == warm, concurrent writers), the real-process CLI summary line, and the live repository's known guards.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { repoGuardTests } from '../scripts/lib/test-impact-repo-guards.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const CLI = join(REPO_ROOT, 'scripts/lib/test-impact-repo-guards.mts')
const SELECTOR = pathToFileURL(join(REPO_ROOT, 'scripts/lib/test-impact.ts')).href
const ROOT_DECL = "const ROOT = join(import.meta.dirname, '..')\n"

function scratchDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A sandboxed per-host cache dir (never the real `~/.cache/kovo`) and a two-lane fan-out (9 fixture tests > 2 lanes: the out-of-process worker path). */
function hostEnv(t: TestContext): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_CACHE_DIR: scratchDir(t, 'kovo-repo-guards-cache-'),
    KOVO_FAST_TEST_JOBS: '2',
  }
  delete env.NODE_TEST_CONTEXT
  return env
}

const cacheFile = (env: NodeJS.ProcessEnv): string =>
  join(env.KOVO_CACHE_DIR ?? '', 'test-impact-repo-guards.json')

/** A temp git work tree (the versioned view a directory edge needs) holding `files`. */
function fixtureRepo(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = scratchDir(t, 'kovo-repo-guards-')
  const init = spawnSync('git', ['init', '-q', root], { encoding: 'utf8' })
  assert.equal(init.status, 0, init.stderr)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const SPAWN_HEAD =
  "import { spawnSync } from 'node:child_process'\nimport { join } from 'node:path'\nimport { test } from 'node:test'\n" +
  ROOT_DECL
const WALK_HEAD =
  "import { readdirSync } from 'node:fs'\nimport { join } from 'node:path'\nimport { test } from 'node:test'\n" +
  ROOT_DECL

const FIXTURE: Readonly<Record<string, string>> = {
  '.gitignore': '/build/\n',
  'src/mod.ts': 'export const answer = 42\n',
  'src/deep/leaf.ts': 'export {}\n',
  'scripts/check-thing.mts': "import { readdirSync } from 'node:fs'\nreaddirSync('.')\n",
  'scripts/check-src.mts':
    "import { readdirSync } from 'node:fs'\nimport { z } from 'zod'\nreaddirSync('src', { recursive: true })\nz.string()\n",
  'scripts/fixture-tool.mts': "console.log('ok')\n",
  'tests/fixtures/own.json': '{"x":1}\n',
  'tests/walks-root.test.ts':
    WALK_HEAD + "test('walk', () => { readdirSync(ROOT, { recursive: true }) })\n",
  'tests/walks-src.test.ts':
    WALK_HEAD + "test('walk', () => { readdirSync(join(ROOT, 'src'), { recursive: true }) })\n",
  'tests/walks-build.test.ts':
    WALK_HEAD + "test('walk', () => { readdirSync(join(ROOT, 'build', 'client')) })\n",
  'tests/spawns-checker.test.ts':
    SPAWN_HEAD +
    "test('check', () => { spawnSync(process.execPath, [join(ROOT, 'scripts/check-thing.mts')], { cwd: ROOT }) })\n",
  'tests/spawns-src-checker.test.ts':
    SPAWN_HEAD +
    "test('check', () => { spawnSync(process.execPath, [join(ROOT, 'scripts/check-src.mts')], { cwd: ROOT }) })\n",
  'tests/temp-in-repo.test.ts':
    "import { mkdtempSync, readdirSync } from 'node:fs'\nimport { join } from 'node:path'\nimport { test } from 'node:test'\n" +
    ROOT_DECL +
    "test('scratch', () => {\n  const dir = mkdtempSync(join(ROOT, '.scratch-'))\n  readdirSync(join(dir, 'out'))\n})\n",
  'tests/helpers/walk.ts':
    "import { readdirSync } from 'node:fs'\nexport function listUnder(dir: string): string[] { return readdirSync(dir) }\n",
  'tests/helper-walk.test.ts':
    "import { join } from 'node:path'\nimport { test } from 'node:test'\nimport { listUnder } from './helpers/walk.ts'\n" +
    ROOT_DECL +
    "test('helper', () => { listUnder(ROOT) })\n",
  'tests/own-fixture.test.ts':
    "import assert from 'node:assert/strict'\nimport { readFileSync } from 'node:fs'\nimport { test } from 'node:test'\n" +
    "import { answer } from '../src/mod.ts'\n" +
    "test('own', () => {\n  const own = JSON.parse(readFileSync(new URL('./fixtures/own.json', import.meta.url), 'utf8'))\n" +
    '  assert.equal(own.x + answer, 43)\n})\n',
  'tests/temp-fixture-spawn.test.ts':
    "import { spawnSync } from 'node:child_process'\nimport { mkdtempSync } from 'node:fs'\nimport { tmpdir } from 'node:os'\n" +
    "import { join } from 'node:path'\nimport { test } from 'node:test'\n" +
    ROOT_DECL +
    "test('fixture run', () => {\n  const dir = mkdtempSync(join(tmpdir(), 'x-'))\n" +
    "  spawnSync(process.execPath, [join(ROOT, 'scripts/fixture-tool.mts'), '--root', dir], { cwd: ROOT })\n})\n",
  'scripts/fast-test-timings.json': JSON.stringify({
    version: 1,
    files: { 'tests/walks-root.test.ts': 1500, 'tests/spawns-checker.test.ts': 700 },
  }),
}
const FIXTURE_TESTS = Object.keys(FIXTURE).filter(f => f.endsWith('.test.ts')).length

test('derived guards: root walk, repo checker spawn, helper-routed root walk and ignored build walk; scoped and fixture effects are not', t => {
  const root = fixtureRepo(t, FIXTURE)
  const scan = repoGuardTests(root, hostEnv(t))
  assert.deepEqual(scan.tests, [
    'tests/helper-walk.test.ts',
    'tests/spawns-checker.test.ts',
    'tests/walks-build.test.ts',
    'tests/walks-root.test.ts',
  ])
  // A non-root walk is a precise directory edge, also inside a spawned checker whose npm import is not a taint.
  assert.deepEqual(scan.edges.get('tests/walks-src.test.ts'), [['src', 'directory']])
  assert.deepEqual(scan.edges.get('tests/spawns-src-checker.test.ts'), [
    ['scripts/check-src.mts', 'import'],
    ['src', 'directory'],
  ])
  // An in-repo mkdtempSync scratch dir names no repo content.
  assert.equal(scan.edges.get('tests/temp-in-repo.test.ts'), undefined)
})

test('outside a git work tree a directory edge has no versioned view: the walker fails closed', t => {
  const root = scratchDir(t, 'kovo-repo-guards-nogit-')
  for (const rel of ['src/mod.ts', 'tests/walks-src.test.ts'] as const) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), FIXTURE[rel] ?? '')
  }
  assert.deepEqual(repoGuardTests(root, hostEnv(t)).tests, ['tests/walks-src.test.ts'])
})

test('selector (real process): add / modify / delete below a directory edge selects its walker, an unrelated edit does not', t => {
  const root = fixtureRepo(t, { ...FIXTURE, 'src/gone.ts': 'export {}\n' })
  rmSync(join(root, 'src/gone.ts')) // a deletion: the changed path no longer exists
  writeFileSync(join(root, 'src/added.ts'), 'export const added = 1\n')
  // One real selector process, one shared graph session: each change set is selected on its own.
  const changes = [['src/added.ts'], ['src/mod.ts'], ['src/gone.ts'], ['src/deep/leaf.ts']]
  const unrelatedChange = ['scripts/fixture-tool.mts']
  const script =
    `const { computeImpactedTests, importGraphSession } = await import(${JSON.stringify(SELECTOR)});` +
    'const graphs = importGraphSession();' +
    `const out = ${JSON.stringify([...changes, unrelatedChange])}.map(changed => {` +
    `  const r = computeImpactedTests(${JSON.stringify(root)}, changed, { kernelScope: 'pre-enqueue-closure', graphs });` +
    '  return { mode: r.mode, reason: r.reason, selected: r.selectedTests, always: r.alwaysOnTests } });' +
    'process.stdout.write(JSON.stringify(out))'
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: root,
    env: hostEnv(t),
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  const results = JSON.parse(r.stdout) as Array<{
    mode: string
    reason: string
    selected: string[]
    always: string[]
  }>
  for (const out of results) assert.equal(out.mode, 'scoped', out.reason)
  const unrelated = results.pop()!
  for (const [i, { selected, always }] of results.entries()) {
    const changed = changes[i]?.[0]
    assert.ok(selected.includes('tests/walks-src.test.ts'), `${changed} selects the src/ walker`)
    assert.ok(
      selected.includes('tests/spawns-src-checker.test.ts'),
      `${changed}: spawned src/ walk`,
    )
    assert.ok(!always.includes('tests/walks-src.test.ts'), 'a directory edge is not always-on')
  }
  assert.ok(
    !unrelated.selected.includes('tests/walks-src.test.ts'),
    'an edit outside src/ does not',
  )
  assert.ok(!unrelated.selected.includes('tests/spawns-src-checker.test.ts'))
  // The whole-repo root walk stays always-on fail-closed, even for an unrelated edit.
  assert.ok(unrelated.always.includes('tests/walks-root.test.ts'))
  assert.ok(
    unrelated.always.includes('tests/walks-build.test.ts'),
    'ignored build/ walk fails closed',
  )
})

test('cache: per-host file outside the tree; a changed test file is re-derived, unchanged entries are reused', t => {
  const root = fixtureRepo(t, FIXTURE)
  const env = hostEnv(t)
  const first = repoGuardTests(root, env)
  assert.ok(!first.tests.includes('tests/own-fixture.test.ts'))
  assert.deepEqual([first.cache.hits, first.cache.misses], [0, FIXTURE_TESTS])
  assert.equal(first.cache.path, cacheFile(env))
  assert.ok(!existsSync(join(root, '.kovo')), 'the scan never writes into the tree')
  const cache = JSON.parse(readFileSync(cacheFile(env), 'utf8')) as {
    tests: Record<string, { reasons: string[] }>
  }
  assert.deepEqual(cache.tests['tests/own-fixture.test.ts']?.reasons, [])
  writeFileSync(
    join(root, 'tests/own-fixture.test.ts'),
    "import { readdirSync } from 'node:fs'\nimport { test } from 'node:test'\ntest('now walks', () => { readdirSync('.') })\n",
  )
  const second = repoGuardTests(root, env)
  assert.ok(second.tests.includes('tests/own-fixture.test.ts'))
  assert.deepEqual([second.cache.hits, second.cache.misses], [FIXTURE_TESTS - 1, 1])
})

test('cache: cold and warm scans give the same guards; a sibling tree reuses the host cache and keeps its entries', t => {
  const env = hostEnv(t)
  const a = fixtureRepo(t, FIXTURE)
  const cold = repoGuardTests(a, env)
  const warm = repoGuardTests(a, env)
  assert.deepEqual(warm.tests, cold.tests)
  assert.deepEqual([warm.cache.hits, warm.cache.misses], [FIXTURE_TESTS, 0])
  // A second worktree of the same content (another gate scratch tree) is fully warm.
  const b = fixtureRepo(t, FIXTURE)
  const sibling = repoGuardTests(b, env)
  assert.deepEqual(sibling.tests, cold.tests)
  assert.deepEqual([sibling.cache.hits, sibling.cache.misses], [FIXTURE_TESTS, 0])
  // An unrelated tree adds its entries without evicting the first tree's.
  const other = fixtureRepo(t, {
    'tests/solo.test.ts': "import { test } from 'node:test'\ntest('x', () => {})\n",
  })
  assert.deepEqual(repoGuardTests(other, env).tests, [])
  assert.deepEqual(repoGuardTests(a, env).cache.misses, 0)
})

test('cache: concurrent real-process cold scans on one host leave a parseable cache and agree', async t => {
  const root = fixtureRepo(t, FIXTURE)
  const env = hostEnv(t)
  const run = async (): Promise<{ code: number | null; out: string; err: string }> => {
    const { child } = spawnDisposable(t, process.execPath, [CLI], {
      cwd: root,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let out = ''
    let err = ''
    child.stdout?.on('data', (d: Buffer) => (out += d.toString()))
    child.stderr?.on('data', (d: Buffer) => (err += d.toString()))
    const code = await new Promise<number | null>(done => child.once('close', c => done(c)))
    return { code, out, err }
  }
  const runs = await Promise.all([run(), run(), run(), run()])
  for (const r of runs) {
    assert.equal(r.code, 0, r.err)
    assert.equal(r.out, runs[0]?.out)
  }
  const cache = JSON.parse(readFileSync(cacheFile(env), 'utf8')) as {
    tests: Record<string, unknown>
  }
  assert.equal(Object.keys(cache.tests).length, FIXTURE_TESTS)
  assert.deepEqual(repoGuardTests(root, env).cache.misses, 0)
})

test('CLI (real process) prints one summary line with the recorded guard time', t => {
  const root = fixtureRepo(t, FIXTURE)
  const r = spawnSync(process.execPath, [CLI], { cwd: root, env: hostEnv(t), encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.stdout, 'repo-guard tests: 4 (recorded 2.2s; 2 without a recorded time)\n')
})

test('live repo: the known repo-wide guards are derived; sub-directory walkers are precise directory edges', () => {
  const scan = repoGuardTests(REPO_ROOT)
  for (const known of [
    'tests/kovo-dispatch-auto-merge-default.test.ts',
    'tests/sys-contract-canary.test.ts',
    'tests/check-prose-coaching-ratchet.test.ts',
    'tests/tw4-foundation.test.ts', // walks the git-ignored UI build output
  ])
    assert.ok(scan.tests.includes(known), `${known} must be derived as a repo-wide guard`)
  // The gate checks out a git worktree: a walk below one directory is selected by changes under it only.
  const scoped: ReadonlyArray<readonly [string, string]> = [
    ['tests/perf-budget-guard.test.ts', 'tests'],
    ['tests/merge-infra-verdict-guard.test.ts', 'scripts'],
  ]
  for (const [test, dir] of scoped) {
    assert.ok(!scan.tests.includes(test), `${test} walks ${dir}/ only`)
    assert.ok(
      scan.edges.get(test)?.some(([p, k]) => p === dir && k === 'directory'),
      `${test} keeps a ${dir}/ directory edge`,
    )
  }
})
