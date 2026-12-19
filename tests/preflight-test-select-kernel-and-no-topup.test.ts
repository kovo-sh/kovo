/**
 * Worker-preflight selection (`scripts/lib/preflight-test-select.ts`, real CLI process): mandatory invariants and
 * no filler top-up.
 *
 *   1. A confirmation-kernel diff always pins `tests/kernel-parity-pin.test.ts` at priority 0, even when nothing
 *      imports the changed file from it and the budget is already exhausted; contract/engine/verify/CLI diffs pin
 *      `tests/sys-contract-canary.test.ts` the same way, and unrelated diffs pin neither.
 *   2. A small diff selects only its concrete impact closure: directory-literal walkers are counted as indirect
 *      observers, never used as budget filler. A suite naming the changed file by path (any extension, even a fixture
 *      literal such as `README.md`) observes it directly: it is selected, outside the budget.
 *   3. Spawned code paths stay in the closure, and a large closure stays bounded by the budget with deferrals.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { PreflightTestSelection } from '../scripts/lib/preflight-test-select.ts'

const SELECTOR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts/lib/preflight-test-select.ts',
)
const PARITY_PIN = 'tests/kernel-parity-pin.test.ts'
const CANARY = 'tests/sys-contract-canary.test.ts'

const FIXTURE: Record<string, string> = {
  'README.md': '# fixture\n',
  'src/server/kernel/oracle.ts': 'export const verdict = 1\n',
  'src/server/engine/loop.ts': 'export const loop = 1\n',
  'src/util.ts': 'export const util = 1\n',
  'scripts/tool.mjs': 'process.stdout.write("ok")\n',
  [PARITY_PIN]: 'export const pin = 1\n',
  [CANARY]: "import { loop } from '../src/server/engine/loop.ts'\nvoid loop\n",
  'tests/oracle-a.test.ts':
    "import { verdict } from '../src/server/kernel/oracle.ts'\nvoid verdict\n",
  'tests/oracle-b.test.ts':
    "import { verdict } from '../src/server/kernel/oracle.ts'\nvoid verdict\n",
  'tests/util.test.ts': "import { util } from '../src/util.ts'\nvoid util\n",
  'tests/tool.test.ts': "export const tool = 'scripts/tool.mjs'\n",
  'tests/readme-fixture.test.ts': "export const name = 'README.md'\n",
  'tests/walk-tests.test.ts':
    "import { join } from 'node:path'\nexport const dir = join(process.cwd(), 'tests')\n",
  'tests/walk-src.test.ts':
    "import { join } from 'node:path'\nexport const dir = join(process.cwd(), 'src')\n",
  'scripts/fast-test-timings.json': JSON.stringify({
    version: 1,
    files: {
      [PARITY_PIN]: 5000,
      [CANARY]: 5000,
      'tests/oracle-a.test.ts': 1000,
      'tests/oracle-b.test.ts': 1000,
      'tests/util.test.ts': 1000,
      'tests/tool.test.ts': 1000,
      'tests/readme-fixture.test.ts': 1000,
      'tests/walk-tests.test.ts': 1000,
      'tests/walk-src.test.ts': 1000,
    },
  }),
}

function fixtureRepo(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'preflight-no-topup-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, body] of Object.entries(FIXTURE)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

function select(root: string, changed: string, budgetMs = 60_000): PreflightTestSelection {
  const args = [
    '--root',
    root,
    '--changed',
    changed,
    '--jobs',
    '1',
    '--budget-ms',
    String(budgetMs),
  ]
  const r = spawnSync(process.execPath, [SELECTOR, ...args], {
    encoding: 'utf8',
    env: { ...process.env, KOVO_FAST_TEST_TIMINGS: 'off' },
  })
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as PreflightTestSelection
}

test('a kernel diff pins the parity pin at priority 0 even past an exhausted budget', t => {
  const root = fixtureRepo(t)
  const sel = select(root, 'src/server/kernel/oracle.ts', 1500)
  assert.equal(sel.mode, 'scoped', sel.reason)
  assert.deepEqual(
    sel.selectedTests,
    [PARITY_PIN],
    'the pin fills the budget alone and is never deferred',
  )
  assert.deepEqual(sel.deferredTests, ['tests/oracle-a.test.ts', 'tests/oracle-b.test.ts'])
  assert.equal(sel.hopsByTest[PARITY_PIN], 0)
  assert.match(sel.reason, /mandatory: tests\/kernel-parity-pin\.test\.ts/)
  // The directory walker of `src` observes the kernel file without importing it: counted, not selected.
  assert.match(sel.reason, /; 1 indirect \(directory-walk \/ non-code path\) observer/)

  const roomy = select(root, 'src/server/kernel/oracle.ts')
  assert.deepEqual(roomy.selectedTests, [
    PARITY_PIN,
    'tests/oracle-a.test.ts',
    'tests/oracle-b.test.ts',
  ])
  assert.ok(
    !roomy.selectedTests.includes(CANARY),
    'a kernel-only diff does not pin the contract canary',
  )
})

test('contract/engine diffs pin the contract canary; unrelated diffs pin no invariant', t => {
  const root = fixtureRepo(t)
  const engine = select(root, 'src/server/engine/loop.ts', 1)
  assert.deepEqual(engine.selectedTests, [CANARY])
  assert.match(engine.reason, /mandatory: tests\/sys-contract-canary\.test\.ts/)

  const plain = select(root, 'src/util.ts')
  assert.deepEqual(plain.selectedTests, ['tests/util.test.ts'])
  assert.doesNotMatch(plain.reason, /mandatory/)
})

test('a small diff never tops up with directory walkers; a direct path observer of the change runs', t => {
  const root = fixtureRepo(t)
  const readme = select(root, 'README.md', 1)
  assert.equal(readme.mode, 'scoped', readme.reason)
  assert.deepEqual(
    readme.selectedTests,
    ['tests/readme-fixture.test.ts'],
    'unbudgeted direct observer',
  )
  assert.deepEqual(readme.deferredTests, [])
  assert.match(readme.reason, /; 0 indirect \(directory-walk \/ non-code path\) observer/)

  const oneTest = select(root, 'tests/util.test.ts')
  assert.equal(oneTest.mode, 'scoped', oneTest.reason)
  assert.deepEqual(oneTest.selectedTests, ['tests/util.test.ts'], 'tests/ walkers are not filler')
  assert.deepEqual(oneTest.deferredTests, [])
  assert.match(oneTest.reason, /; 1 indirect/)
})

test('a spawned code path stays in the concrete closure', t => {
  const root = fixtureRepo(t)
  const sel = select(root, 'scripts/tool.mjs')
  assert.deepEqual(sel.selectedTests, ['tests/tool.test.ts'])
  assert.equal(sel.hopsByTest['tests/tool.test.ts'], 1)
})
