/**
 * A spawned script's unresolved directory walk is unbounded whatever the script does first: an earlier reason
 * (here, spawning a child) never hides it, so `matchedGuardTests` selects its guard on any branch change. A script
 * whose only walk is a bounded literal stays out of `unresolvedWalks`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { matchedGuardTests } from '../scripts/lib/pre-enqueue-matched-guards.mts'
import { repoGuardTests } from '../scripts/lib/test-impact-repo-guards.mts'
import { importGraphSession } from '../scripts/lib/test-impact.ts'
import { write } from './helpers/test-impact-fixture.ts'

const ROOT =
  "import { join, resolve } from 'node:path'; const ROOT = resolve(import.meta.dirname, '..')\n"
const SPAWN = "import { spawnSync } from 'node:child_process'\n"
const LIST = "import { readdirSync } from 'node:fs'\n"
const runs = (script: string) =>
  ROOT +
  SPAWN +
  `spawnSync(process.execPath, [join(ROOT, 'scripts', '${script}')], { cwd: ROOT })\n`
const SPAWN_THEN_WALK = 'tests/spawn-then-walk.test.ts'
const LITERAL_WALK = 'tests/literal-walk.test.ts'

function fixture(t: TestContext): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'repo-guards-walk-after-spawn-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  assert.equal(spawnSync('git', ['init', '-q', root]).status, 0)
  for (const [file, contents] of Object.entries({
    'src/server/index.ts': 'export {}',
    'src/other.ts': 'export {}',
    // Spawns a child FIRST (a reason of its own), THEN lists a directory computed at run time.
    'scripts/spawn-then-walk.mts':
      SPAWN +
      LIST +
      "spawnSync('git', ['status'], { cwd: process.cwd() })\nreaddirSync(process.env.SCAN_DIR!)\n",
    'scripts/literal-walk.mts': LIST + "readdirSync('src/server')\n",
    [SPAWN_THEN_WALK]: runs('spawn-then-walk.mts'),
    [LITERAL_WALK]: runs('literal-walk.mts'),
  }))
    write(root, file, contents)
  return root
}

test('a walk over a computed root after an earlier spawn is unbounded and always matched', t => {
  const root = fixture(t)
  const env = { ...process.env, KOVO_CACHE_DIR: join(root, '.cache') }
  const scan = repoGuardTests(root, env)
  assert.deepEqual(scan.unresolvedWalks, [SPAWN_THEN_WALK])
  assert.ok(scan.tests.includes(SPAWN_THEN_WALK))
  assert.deepEqual(
    scan.edges.get(LITERAL_WALK)?.find(([p]) => p === 'src/server'),
    ['src/server', 'directory'],
    'a bounded literal walk keeps its directory edge',
  )
  const prior = process.env.KOVO_CACHE_DIR
  process.env.KOVO_CACHE_DIR = env.KOVO_CACHE_DIR
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_CACHE_DIR
    else process.env.KOVO_CACHE_DIR = prior
  })
  const matched = matchedGuardTests(
    root,
    { changed: ['src/other.ts'], mainChanged: [] },
    new Set(),
    importGraphSession(),
  )
  assert.ok(matched.tests.includes(SPAWN_THEN_WALK), matched.why)
  assert.ok(
    !matched.tests.includes(LITERAL_WALK),
    'a bounded walk is not matched by an unrelated change',
  )
})
