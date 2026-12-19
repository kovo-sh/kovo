// A preflight import-graph error must fail closed: the pre-enqueue scope widens to the whole fast inventory. An empty
// list would make checkMergedTree return a conclusive pass over zero suites (verdict 'passed', ticket 'verified').
// Hermetic fixture repo (no git): an unreadable imported helper makes the graph builder throw.
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { selectPreEnqueueScope } from '../scripts/lib/pre-enqueue-test-scope.mts'
import { attestedLane } from '../scripts/lib/pre-enqueue-tree-attestation.mts'
import { selectGatePreflightTests } from '../scripts/lib/preflight-test-select.ts'

const PASS = "import test from 'node:test'\ntest('ok', () => {})\n"
// Joined at runtime: a literal bundle path would make THIS test opaque to the real repo graph (test-impact-graph).
const BUNDLE_READ = `// Reads ${['build', 'server', 'server.js'].join('/')}\n`
const root = mkdtempSync(join(tmpdir(), 'pre-enqueue-fail-closed-'))
const helper = join(root, 'scripts/lib/h.mts')
after(() => {
  chmodSync(helper, 0o644)
  rmSync(root, { recursive: true, force: true })
})
for (const [file, body] of Object.entries({
  'scripts/lib/h.mts': 'export const h = 1\n',
  'tests/a.test.ts': `import '../scripts/lib/h.mts'\n${PASS}`,
  'tests/u.test.ts': PASS,
  'tests/bundle.test.ts': `${BUNDLE_READ}${PASS}`,
})) {
  mkdirSync(dirname(join(root, file)), { recursive: true })
  writeFileSync(join(root, file), body)
}
chmodSync(helper, 0o000)
const env = {
  KOVO_FAST_TEST_JOBS: '1',
  KOVO_FAST_TEST_TIMINGS: 'off',
  KOVO_PREFLIGHT_TEST_BUDGET_MS: '2500',
}

test(
  'a preflight graph error runs the full fast inventory, never zero suites',
  { skip: process.getuid?.() === 0 && 'root reads mode-000 files' },
  () => {
    const changed = ['scripts/lib/h.mts']
    const preflight = selectGatePreflightTests(root, changed, env)
    assert.equal(preflight.mode, 'error', preflight.reason)
    const pick = selectPreEnqueueScope(root, { changed, mainChanged: [] }, env)
    // The whole inventory, build-artifact consumers included (never deferred: the tree check builds first).
    assert.deepEqual(pick.tests, ['tests/a.test.ts', 'tests/bundle.test.ts', 'tests/u.test.ts'])
    assert.match(
      pick.selection,
      /^scoped: fail-closed to the full fast inventory: preflight test graph error/,
    )
    // Scoped lane: the receipt reuses exactly its `ran` list, never a full-lane requirement.
    assert.equal(attestedLane(pick.selection), 'scoped')
  },
)
