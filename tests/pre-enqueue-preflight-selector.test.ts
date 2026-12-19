// The pre-enqueue check selects with the worker-preflight selector: hop-0 tests, mandatory pins, then the concrete
// closure within the wall-clock budget. Opaque loaders and over-budget closure suites stay the merge gate's, the label
// is always `scoped:`, and so its receipt never satisfies a full-lane reuse check. Hermetic fixture repo (no git).
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { planMultiDeltaGate } from '../scripts/lib/pre-enqueue-multi-delta.mts'
import { selectPreEnqueueScope } from '../scripts/lib/pre-enqueue-test-scope.mts'
import {
  attestedLane,
  planAttestedGate,
  TREE_ATTESTATION_VERSION,
  type TreeAttestation,
} from '../scripts/lib/pre-enqueue-tree-attestation.mts'
import { selectGatePreflightTests } from '../scripts/lib/preflight-test-select.ts'

const PASS = "import test from 'node:test'\ntest('ok', () => {})\n"
const root = mkdtempSync(join(tmpdir(), 'pre-enqueue-preflight-'))
after(() => rmSync(root, { recursive: true, force: true }))
for (const [file, body] of Object.entries({
  'scripts/lib/a.mts': 'export const a = 1\n',
  'scripts/lib/b.mts': "import { a } from './a.mts'\nexport const b = a\n",
  'src/server/kernel/k.ts': 'export const k = 1\n',
  'tests/a.test.ts': `import '../scripts/lib/a.mts'\n${PASS}`,
  'tests/b.test.ts': `import '../scripts/lib/b.mts'\n${PASS}`,
  'tests/bundle.test.ts': `// Reads build/server/server.js\nimport '../scripts/lib/a.mts'\n${PASS}`,
  'tests/dyn.test.ts': `${PASS}await import(process.env.DYN_MODULE!)\n`,
  'tests/kernel-parity-pin.test.ts': PASS,
  'tests/tp-scenarios-parity.test.ts': PASS,
  ...Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`tests/u${i}.test.ts`, PASS])),
})) {
  mkdirSync(dirname(join(root, file)), { recursive: true })
  writeFileSync(join(root, file), body)
}
// Unknown suites cost 1 s each (no timing seed): one job and a 2.5 s budget fit two closure suites.
const env = {
  KOVO_FAST_TEST_JOBS: '1',
  KOVO_FAST_TEST_TIMINGS: 'off',
  KOVO_PREFLIGHT_TEST_BUDGET_MS: '2500',
}
const scope = (changed: string[], e: Record<string, string> = env) =>
  selectPreEnqueueScope(root, { changed, mainChanged: [] }, e)

test('a typical scripts change runs the preflight set: opaque loaders and over-budget suites stay the merge gate', () => {
  const pick = scope(['scripts/lib/a.mts'])
  const preflight = selectGatePreflightTests(root, ['scripts/lib/a.mts'], env)
  assert.deepEqual(preflight.selectedTests, ['tests/a.test.ts', 'tests/bundle.test.ts'])
  assert.deepEqual(preflight.deferredTests, ['tests/b.test.ts'])
  // The bundle suite consumes a build artifact: selected and run (the tree check builds first), never deferred.
  assert.deepEqual(pick.tests, ['tests/a.test.ts', 'tests/bundle.test.ts'])
  assert.equal('deferred' in pick, false)
  assert.match(pick.selection, /^scoped: preflight-affected: 2\/3 .*1 deferred to the merge gate/)
  assert.ok(!pick.tests.includes('tests/dyn.test.ts'), 'opaque loader left to the merge gate')
})

test('a build-input change runs the same selected build-artifact consumers', () => {
  const pick = scope(['package.json', 'scripts/lib/a.mts'])
  assert.deepEqual(pick.tests, ['tests/a.test.ts', 'tests/bundle.test.ts'])
})

test('kernel pins stay selected whatever the budget', () => {
  const pick = scope(['src/server/kernel/k.ts'], { ...env, KOVO_PREFLIGHT_TEST_BUDGET_MS: '1' })
  assert.deepEqual(pick.tests, [
    'tests/kernel-parity-pin.test.ts',
    'tests/tp-scenarios-parity.test.ts',
  ])
  assert.match(pick.selection, /^scoped: preflight-affected: .*mandatory: tests\/kernel-parity-pin/)
})

test('a receipt from the preflight lane never satisfies a full-suite reuse check', () => {
  const required = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/dyn.test.ts']
  // Gate selection machinery and package manifests turned the old selection FULL: the preflight lane stays scoped.
  for (const changed of [
    ['scripts/worker-gate.sh', 'scripts/lib/a.mts'],
    ['package.json', 'scripts/lib/a.mts'],
  ]) {
    const pick = scope(changed)
    const lane = attestedLane(pick.selection)
    assert.equal(lane, 'scoped', pick.selection)
    const entry: TreeAttestation = {
      v: TREE_ATTESTATION_VERSION,
      mergedTreeSha: 'm',
      baseTreeSha: 'b',
      gateFingerprint: 'f',
      toolchain: { deps: 'd', ts: 't', node: 'n', day: 'y' },
      lane: lane!,
      passedAt: 0,
      branch: 'agents/x',
      headSha: 'h',
      mergedSha: 'm',
      ran: pick.tests,
      checks: ['tsc', 'static'],
    }
    const miss = { hit: false, reason: 'lane_narrower_than_required:full' }
    assert.deepEqual(planAttestedGate({ lane: 'full', tests: required }, [entry]), miss)
    assert.deepEqual(
      planMultiDeltaGate({ lane: 'full', tests: required }, [{ entry, rerun: [] }]),
      miss,
    )
    // Per suite, a scoped requirement still reuses exactly what ran.
    const hit = planAttestedGate({ lane: 'scoped', tests: required }, [entry])
    assert.ok(hit.hit, JSON.stringify(hit))
    assert.deepEqual(hit.residual, ['tests/b.test.ts', 'tests/dyn.test.ts'])
  }
})
