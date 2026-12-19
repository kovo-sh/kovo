// Pre-enqueue selection over fixture repositories: the scoped closure follows concrete dependencies and crosses
// barrels and ports only when they change, and a real enqueue attests its preflight selection as scoped (never full):
// a selected build-artifact consumer is never deferred: the check builds the bundle once, then runs it. A value
// binding is a concrete dependency; an evaluation-only edge (`import './x'`) to a
// changed module stays selected here: pre-enqueue selection has no base ref, so the module's pre-change evaluation is
// unknown and observes (fail closed; base-ref narrowing: `tests/test-impact-deleted-side-effect.test.ts`).
// Real-repository selection cases: `tests/pre-enqueue-trim-floor-and-deferred-build.test.ts`.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { selectPreEnqueueTests } from '../scripts/lib/pre-enqueue-check.mts'
import {
  planAttestedGate,
  readTreeAttestations,
  treeAttestationPath,
} from '../scripts/lib/pre-enqueue-tree-attestation.mts'
import { PASSING_TEST, preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { BUNDLE_FILE, BUNDLE_TEST } from './helpers/slow-split-pre-enqueue-bundle.ts'
// These cases pin the default impacted-suite runner path (KOVO_PRE_ENQUEUE_RUN_TESTS=0 is the static-only opt-out).
delete process.env.KOVO_PRE_ENQUEUE_RUN_TESTS

test('scoped closure follows concrete dependencies and crosses barrels and ports when changed', t => {
  const root = mkdtempSync(join(tmpdir(), 'pre-enqueue-closure-'))
  t.after(() => rmSync(root, { force: true, recursive: true }))
  for (const [file, body] of Object.entries({
    'scripts/kernel-manifest.json': '{"files":["src/kernel-leaf.ts"]}',
    'scripts/size-baseline.json': '{}',
    'src/leaf.ts': 'export const leaf = 1',
    'src/index.ts': "export { leaf } from './leaf.ts'",
    'src/example-port.ts': "export { leaf } from './leaf.ts'",
    'src/helper.ts': "import { leaf } from './leaf.ts'\nexport const helper = () => leaf",
    'src/eval-only.ts': "import './leaf.ts'",
    'src/kernel-leaf.ts': 'export const leaf = 1',
    'src/server/app/cli/entry.ts': 'export const cli = 1',
    [BUNDLE_TEST]: `// Requires ${BUNDLE_FILE}\n${PASSING_TEST}`,
    'tests/leaf.test.ts': "import { helper } from '../src/helper.ts'\nhelper()",
    'tests/eval-only.test.ts': "import '../src/eval-only.ts'",
    'tests/exact-path.test.ts': "const path = 'src/leaf.ts'",
    'tests/barrel.test.ts': "import '../src/index.ts'",
    'tests/port.test.ts': "import '../src/example-port.ts'",
    'tests/opaque.test.ts': 'import(process.env.TEST_MODULE!)',
    'tests/kernel-unrelated.test.ts': PASSING_TEST,
    'tests/kernel-parity-pin.test.ts': PASSING_TEST,
    'tests/kernel-evidence-view-firewall.test.ts': PASSING_TEST,
    'tests/scripts-json-selector-coverage.test.ts': PASSING_TEST,
    'tests/suite-governance-ratchets.test.ts': PASSING_TEST,
    'tests/sim/changed.test.ts': PASSING_TEST,
    'tests/walker.test.ts': "const path = 'src'",
  })) {
    mkdirSync(dirname(join(root, file)), { recursive: true })
    writeFileSync(join(root, file), body)
  }
  const select = (changed: string[]) =>
    selectPreEnqueueTests(root, changed, {}, { maxClosureRatio: 1 }).tests
  assert.deepEqual(select(['src/leaf.ts', 'tests/sim/changed.test.ts']), [
    'tests/eval-only.test.ts',
    'tests/exact-path.test.ts',
    'tests/leaf.test.ts',
    'tests/opaque.test.ts',
    'tests/sim/changed.test.ts',
  ])
  assert.deepEqual(select(['src/index.ts', 'src/example-port.ts']), [
    'tests/barrel.test.ts',
    'tests/opaque.test.ts',
    'tests/port.test.ts',
  ])
  // The kernel closure selects the build consumer too: it runs (never deferred) after one bundle build.
  assert.deepEqual(select(['scripts/size-baseline.json', 'src/kernel-leaf.ts']), [
    BUNDLE_TEST,
    'tests/kernel-evidence-view-firewall.test.ts',
    'tests/kernel-parity-pin.test.ts',
    'tests/kernel-unrelated.test.ts',
    'tests/opaque.test.ts',
    'tests/scripts-json-selector-coverage.test.ts',
    'tests/suite-governance-ratchets.test.ts',
  ])
  assert.deepEqual(select(['src/server/app/cli/entry.ts']), [BUNDLE_TEST, 'tests/opaque.test.ts'])
})

test('real enqueue attests the preflight selection as scoped and builds once for a selected bundle contract', t => {
  const fixture = preEnqueueRepo()
  t.after(fixture.dispose)
  rmSync(join(fixture.repo, 'tsconfig.json'))
  const testsDir = join(fixture.repo, 'tests')
  for (const name of readdirSync(testsDir))
    if (name.endsWith('.test.ts') && name !== 'm.test.ts') rmSync(join(testsDir, name))
  // The attestation fingerprints the worker gate blob in the merged tree.
  const scriptsDir = join(fixture.repo, 'scripts')
  rmSync(scriptsDir)
  mkdirSync(scriptsDir)
  for (const name of readdirSync(join(REPO_ROOT, 'scripts'))) {
    const source = join(REPO_ROOT, 'scripts', name)
    const target = join(scriptsDir, name)
    if (name === 'worker-gate.sh' || name === 'kernel-manifest.json') copyFileSync(source, target)
    else symlinkSync(source, target)
  }
  fixture.commit({
    'package.json': JSON.stringify({ scripts: { build: 'node make-bundle.mjs' } }),
    'src/bundle.ts': 'export const bundle = 1\n',
    [BUNDLE_TEST]:
      "import assert from 'node:assert/strict'\nimport test from 'node:test'\nimport { existsSync } from 'node:fs'\n" +
      "import '../src/bundle.ts'\n" +
      `test('bundle exists', () => assert.ok(existsSync('${BUNDLE_FILE}')))\n`,
    'make-bundle.mjs':
      "import { mkdirSync, writeFileSync } from 'node:fs'\n" +
      `mkdirSync('${dirname(BUNDLE_FILE)}', { recursive: true })\nwriteFileSync('${BUNDLE_FILE}', '')\n`,
  })

  const env = {
    ...process.env,
    KOVO_POOL_OFF: '1',
    KOVO_STATE_DIR: seedThisHostTrainRecord(join(fixture.root, 'state')),
  }
  const enqueue = (branch: string, files: Record<string, string>) => {
    fixture.git('switch', '-qc', branch, 'main')
    fixture.commit(files)
    const result = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs'),
        'enqueue',
        '--branch',
        branch,
        '--repo',
        fixture.repo,
      ],
      { cwd: fixture.repo, env, encoding: 'utf8' },
    )
    assert.equal(result.status, 0, result.stderr)
    const entry = readTreeAttestations(treeAttestationPath(env)).find(e => e.branch === branch)
    assert.ok(entry, result.stderr)
    return { entry, log: result.stderr }
  }
  // The branch edits the importees of tests/m.test.ts and the bundle contract (both hop 1). No build input changed,
  // yet the build-artifact consumer runs (never deferred): the check builds the bundle once, so the bundle exists
  // when the contract runs, and the receipt attests exactly what ran, under the scoped lane.
  const bundleSrc = { 'src/bundle.ts': 'export const bundle = 2\n' }
  const touched = { 'src/m.ts': 'export const m: number = 1 // touched\n', ...bundleSrc }
  const { entry, log } = enqueue('agents/trimmed', touched)
  assert.match(log, /PRE_ENQUEUE_CHECK .* selection="scoped: preflight-affected: /)
  assert.doesNotMatch(log, /deferred_build=/)
  assert.equal(entry.lane, 'scoped')
  assert.ok(entry.ran.includes('tests/m.test.ts'))
  assert.ok(entry.ran.includes(BUNDLE_TEST), 'the build consumer ran against the built bundle')
  const required = ['tests/m.test.ts', BUNDLE_TEST]
  assert.deepEqual(planAttestedGate({ lane: 'full', tests: required }, [entry]), {
    hit: false,
    reason: 'lane_narrower_than_required:full',
  })
  const scoped = planAttestedGate({ lane: 'scoped', tests: required }, [entry])
  assert.ok(scoped.hit && scoped.residual.length === 0, JSON.stringify(scoped))

  const packaged = enqueue('agents/packaged', {
    'package.json': JSON.stringify({ scripts: { build: 'node make-bundle.mjs' }, private: true }),
    ...bundleSrc,
  })
  assert.equal(packaged.entry.lane, 'scoped')
  assert.ok(packaged.entry.ran.includes(BUNDLE_TEST))
  assert.doesNotMatch(packaged.log, /deferred_build=/)
})
