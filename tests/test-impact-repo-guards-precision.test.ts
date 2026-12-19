import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { computeImpactedTests } from '../scripts/lib/test-impact.ts'
import { write } from './helpers/test-impact-fixture.ts'

const ROOT =
  "import { join, resolve } from 'node:path'; const ROOT = resolve(import.meta.dirname, '..')\n"
const SPAWN = "import { execFileSync, spawnSync } from 'node:child_process'\n"
const LIST = "import { readdirSync } from 'node:fs'\n"
const WALK_FIXTURE = 'tests/fixture-walk.test.ts'
const READ_SCRIPT = 'tests/script-read.test.ts'
const RUN_SCRIPT = 'tests/script-run.test.ts'
const WALK_SOURCE = 'tests/sys-contract-canary.test.ts'
const WALK_TESTS = 'tests/test-inventory-guard.test.ts'
const WALK_SCRIPTS = 'tests/check-kernel-purity-fixture.test.ts'
const AMBIGUOUS_WALK = 'tests/dynamic-fixture-walk.test.ts'
const SCAN_SCRIPT = 'tests/scanner-run.test.ts'
const DYNAMIC_SCRIPT = 'tests/dynamic-run.test.ts'
const FIXTURE_FILE = 'tests/fixtures/quirk-matrix/open-fn/item.json'
const READ_FILE = 'scripts/verify-flip-gates.sh'
const RUN_FILE = 'scripts/coord-backlog-drainer.mts'
const RUN_IMPORT = 'scripts/lib/drainer-helper.mts'

function fixture(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'repo-guards-precision-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  // A git work tree: directory edges need its versioned view (outside one they fail closed).
  assert.equal(spawnSync('git', ['init', '-q', root]).status, 0)
  for (const [file, contents] of Object.entries({
    'src/server/index.ts': 'export {}',
    [FIXTURE_FILE]: '{}',
    [READ_FILE]: '#!/bin/sh\n',
    [RUN_FILE]: "import { msg } from './lib/drainer-helper.mts'; console.log(msg)",
    [RUN_IMPORT]: "export const msg = 'ready'",
    'scripts/scanner.mts': "import { inspect } from './lib/inspect.mts'; inspect()",
    'scripts/lib/inspect.mts': LIST + "export function inspect() { readdirSync('src/server') }",
    [WALK_FIXTURE]:
      ROOT + LIST + "readdirSync(join(ROOT, 'tests', 'fixtures', 'quirk-matrix', 'open-fn'))",
    [READ_SCRIPT]:
      ROOT +
      "import { readFileSync } from 'node:fs'\n" +
      "for (const file of ['verify-flip-gates.sh']) readFileSync(join(ROOT, 'scripts', file))",
    [RUN_SCRIPT]:
      ROOT +
      SPAWN +
      "const argv = [resolve(ROOT, 'scripts', 'coord-backlog-drainer.mts')]; execFileSync(process.execPath, argv, { cwd: ROOT })",
    [WALK_SOURCE]: ROOT + LIST + "readdirSync(join(ROOT, 'src', 'server'), { recursive: true })",
    [WALK_TESTS]: ROOT + LIST + "readdirSync(join(ROOT, 'tests'), { recursive: true })",
    [WALK_SCRIPTS]: ROOT + LIST + "readdirSync(resolve(ROOT, 'scripts'))",
    [AMBIGUOUS_WALK]: ROOT + LIST + "readdirSync(join(ROOT, 'tests', process.env.SUBDIR!))",
    [SCAN_SCRIPT]: ROOT + SPAWN + "spawnSync('node', ['scripts/scanner.mts'], { cwd: ROOT })",
    [DYNAMIC_SCRIPT]: ROOT + SPAWN + "spawnSync('node', [process.env.CHECKER!], { cwd: ROOT })",
  }))
    write(root, file, contents)
  return root
}

const preEnqueue = { blocksIndirectImpact: () => false }

test('pre-enqueue follows precise fixture, read, subprocess and directory-walk dependencies and retains repository walkers', t => {
  const root = fixture(t)
  // Walkers below one directory (also inside a spawned script) are selected by changes under it; an unresolved
  // spawned script stays a repo-wide guard.
  const guards = [DYNAMIC_SCRIPT]
  for (const [file, expected] of [
    ['src/server/index.ts', [SCAN_SCRIPT, WALK_SOURCE]],
    [FIXTURE_FILE, [AMBIGUOUS_WALK, WALK_FIXTURE, WALK_TESTS]],
    [READ_FILE, [READ_SCRIPT, WALK_SCRIPTS]],
    [RUN_FILE, [RUN_SCRIPT, WALK_SCRIPTS]],
    [RUN_IMPORT, [RUN_SCRIPT, WALK_SCRIPTS]],
  ] as const) {
    const result = computeImpactedTests(root, [file], { preEnqueue })
    assert.equal(result.mode, 'scoped', result.reason)
    assert.deepEqual(result.alwaysOnTests, guards, file)
    assert.deepEqual(result.selectedTests, [...guards, ...expected].sort(), file)
  }

  // A warm derivation must be invalidated when a spawned script's import becomes a repository walker.
  write(root, RUN_IMPORT, LIST + "readdirSync('.'); export const msg = 'ready'")
  const result = computeImpactedTests(root, ['src/server/index.ts'], { preEnqueue })
  assert.equal(result.mode, 'scoped', result.reason)
  assert.deepEqual(result.alwaysOnTests, [...guards, RUN_SCRIPT].sort())
})
