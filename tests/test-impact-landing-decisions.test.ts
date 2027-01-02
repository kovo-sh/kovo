/**
 * What a landing decides from the picker's answers, in a scratch repo:
 *   - the lane of a critical landing (`portsInCheckout` + `planFastImpactGate`): an edited kernel test, also one that loses
 *     its tag, and kernel data take the full merge gate, and so does a file that leads to no test;
 *   - a program that is found only through its folder runs the test that reads the folder, in both lanes;
 *   - the search for the branch that broke a batch (`testReaches` + `attributeFailingTests`): a kernel edit is linked to a
 *     test that reads the kernel's files through their manifest, a module to a test that starts its program through a
 *     shell script, and a case file to a test whose helper lists the folder.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { portsInCheckout } from '../scripts/lib/fast-impact-ports.mts'
import {
  attributeFailingTests,
  closureReach,
  formatTestOwnershipLine,
  type GitRunner,
} from '../scripts/lib/merge-batch-blame.mts'
import { planFastImpactGate } from '../scripts/lib/post-merge-full-sweep.mts'
import { testReaches } from '../scripts/lib/test-reach-op.mts'
import { gateLaneFixture, type GateLaneFixture } from './helpers/gate-lane-fixture.ts'

const GUARDS = ['tests/kernel-parity-pin.test.ts', 'tests/sys-contract-canary.test.ts']

/** The ports and the lane of a critical landing that commits `files`, put together as `planFromPorts` does. */
function criticalLanding(f: GateLaneFixture, files: Readonly<Record<string, string>>) {
  const base = f.git('rev-parse', 'HEAD')
  for (const [file, text] of Object.entries(files)) f.put(file, text)
  f.git('add', '-A')
  f.git('commit', '-qm', 'landing')
  const ports = portsInCheckout(f.repo, Object.keys(files), base, GUARDS)
  const plan = planFastImpactGate({
    priorities: ['critical'],
    changedFiles: ports.changedFiles,
    impact: () => ports.impact,
    select: () => ports.selection,
    exists: g => !ports.missingGuards.includes(g),
  })
  return { ports, plan }
}

test('a critical landing that edits a kernel test takes the gate that runs the kernel tests', t => {
  const TAGGED = 'tests/session-rules.test.ts'
  const f = gateLaneFixture(t, { [TAGGED]: '// @kernel\nexport {}\n' })
  // The second edit takes the tag away: only the base still has it.
  for (const text of ['// @kernel\nexport const edited = 1\n', 'export const edited = 2\n']) {
    const { ports, plan } = criticalLanding(f, { [TAGGED]: text })
    assert.ok(
      ports.selection.kind === 'graph' &&
        ports.selection.selectedTests.includes('tests/oracle.test.ts'),
      'the merge gate itself runs the kernel tests for this edit',
    )
    assert.equal(plan.kind, 'full_sync', JSON.stringify(plan))
  }
  const plain = criticalLanding(f, { [TAGGED]: 'export const edited = 3\n' })
  assert.equal(plain.plan.kind, 'fast_impact_p0', JSON.stringify(plain.plan))
  // A new parity case is kernel data here, though the merge gate would run its own shard alone.
  const shard = 'tests/dj-prove-cross-oracle-parity-shard-0.test.ts'
  const pins = [
    shard.replace('-shard-0', ''),
    'tests/kernel-parity-pin-per-file-directory.test.ts',
    'tests/check-contract-change-history.test.ts',
  ]
  criticalLanding(f, Object.fromEntries([shard, ...pins].map(p => [p, 'export {}\n'])))
  const data = criticalLanding(f, { 'tests/parity/corpus/new.json': '{"id":"new"}\n' })
  assert.match(data.ports.selection.reason, /; added parity corpus: /)
  assert.equal(data.plan.kind, 'full_sync', JSON.stringify(data.plan))
})

test('a critical landing of a file that leads to no test takes the normal merge check, and says so', t => {
  const FILE = 'ops/sensor/sensor.bpf.c'
  // A repo rule test: it reads every file of the repository.
  const RULE =
    "import { execFileSync } from 'node:child_process'\nimport { join } from 'node:path'\n" +
    "import { test } from 'node:test'\nconst ROOT = join(import.meta.dirname, '..')\n" +
    "test('no tabs', () => void execFileSync('git', ['ls-files'], { cwd: ROOT }))\n"
  const f = gateLaneFixture(t, { [FILE]: 'int a;\n', 'tests/repo-rule.test.ts': RULE })
  const NEAR = 'tests/session-user.test.ts'
  const landings: readonly Readonly<Record<string, string>>[] = [
    { [FILE]: 'int b;\n' },
    // Also beside a file that has a test.
    { [FILE]: 'int c;\n', [NEAR]: 'export {}\n' },
  ]
  for (const files of landings) {
    const { plan } = criticalLanding(f, files)
    const reason = `no test is near ${FILE}`
    assert.deepEqual(plan, { kind: 'full_sync', reason })
  }
  const alone = criticalLanding(f, { [NEAR]: 'export const edited = 1\n' })
  assert.equal(alone.plan.kind, 'fast_impact_p0', JSON.stringify(alone.plan))
})

const ASSET = 'packages/cli/assets/lab/server.mjs'
const FOLDER_READER = 'tests/program-files.test.ts'
const FOUND_BY_FOLDER = {
  // As packages/cli/src/lab-program-files.mjs does it.
  'packages/cli/src/program-files.mjs':
    "import { readdirSync, readFileSync } from 'node:fs'\n" +
    "const assets = new URL('../assets/', import.meta.url)\n" +
    'export const programFiles = folder => readdirSync(new URL(folder, assets))\n' +
    "  .map(name => readFileSync(new URL(`${folder}/${name}`, assets), 'utf8'))\n",
  [ASSET]: "import './port.mjs'\n",
  'packages/cli/assets/lab/port.mjs': 'export const port = 1\n',
  [FOLDER_READER]:
    "import assert from 'node:assert/strict'\nimport { test } from 'node:test'\n" +
    "import { programFiles } from '../packages/cli/src/program-files.mjs'\n" +
    "test('the program listens', () => assert.match(programFiles('lab').join(''), /port = 1/))\n",
}
const NAMES_ITS_OWN = {
  'tests/writes-its-own-server.test.ts':
    "import { mkdtempSync, writeFileSync } from 'node:fs'\nimport { tmpdir } from 'node:os'\n" +
    "import { join } from 'node:path'\nimport { test } from 'node:test'\n" +
    "test('x', () => writeFileSync(join(mkdtempSync(join(tmpdir(), 'own-')), 'server.mjs'), ''))\n",
}
for (const [what, files] of [
  ['no test says the name', FOUND_BY_FOLDER],
  ['another test writes a server.mjs of its own', { ...FOUND_BY_FOLDER, ...NAMES_ITS_OWN }],
] as const)
  test(`a broken program runs the test that reads it through its folder (${what})`, async t => {
    const f = gateLaneFixture(t, files)
    const run = () => {
      const { NODE_TEST_CONTEXT: _context, ...env } = process.env
      return spawnSync(process.execPath, ['--test', FOLDER_READER], { cwd: f.repo, env }).status
    }
    assert.equal(run(), 0)
    // The program itself, and a module that only the program imports.
    for (const [file, text] of [
      [ASSET, "import './port.mjs'\n// edited\n"],
      ['packages/cli/assets/lab/port.mjs', 'export const port = 2\n'],
    ] as const) {
      const { ports, plan: p0 } = criticalLanding(f, { [file]: text })
      assert.ok(
        ports.selection.kind === 'full' || ports.selection.selectedTests.includes(FOLDER_READER),
        `${file}: ${ports.selection.reason}`,
      )
      assert.ok(p0.kind !== 'fast_impact_p0' || p0.tests.includes(FOLDER_READER), file)
      const plan = await f.plan()
      assert.ok(plan.mode === 'full' || plan.scopedTestFiles.includes(FOLDER_READER), plan.reason)
    }
    assert.equal(run(), 1, 'the change breaks this test')
  })

/**
 * The branch `guilty` breaks `failing`, `innocent` edits something else that it imports, and a third one neither: the
 * search may find no owner (every member is then tried alone: slow, never wrong), but none without the guilty branch.
 */
function assertGuiltyNotCleared(
  t: TestContext,
  f: GateLaneFixture,
  failing: string,
  edits: Readonly<Record<'guilty' | 'innocent', readonly [file: string, text: string]>>,
): void {
  const base = f.git('rev-parse', 'HEAD')
  const other = ['src/other.ts', 'export const other = 2\n'] as const
  const group = Object.entries({ ...edits, other }).map(([name, [file, text]]) => {
    f.git('checkout', '-q', '-b', name, base)
    f.put(file, text)
    f.git('commit', '-qam', name)
    const run = spawnSync(process.execPath, [join(f.repo, failing)], { cwd: f.repo })
    assert.equal(run.status !== 0, name === 'guilty', `${name}: exit ${run.status} ${run.stderr}`)
    return { name, sha: f.git('rev-parse', 'HEAD') }
  })
  f.git('checkout', '-q', 'main')

  const git: GitRunner = (cwd, args) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
    return { ok: r.status === 0, out: r.stdout.trim() }
  }
  const owned = attributeFailingTests(
    git,
    f.repo,
    { baseSha: base, group, failing: [failing], baseRed: [] },
    {
      // As `testReachIn` (merge-batch-flake-attribution.mts).
      reach: changed => ({
        kind: 'reached',
        reaches: testReaches(f.repo, changed).map(closureReach),
      }),
    },
  )
  t.diagnostic(formatTestOwnershipLine(owned, 1))
  if (owned.kind === 'ambiguous') return
  const names = owned.owners.map(o => o.member.name)
  assert.ok(names.includes('guilty'), `ejected without the guilty branch: ${names.join(', ')}`)
}

test('a kernel change reaches the kernel rule test that reads the files of the manifest', t => {
  const RULE = 'tests/seq-window-guard.test.ts'
  const f = gateLaneFixture(t, {
    [RULE]:
      "import { readFileSync } from 'node:fs'\n" +
      "import { join } from 'node:path'\n" +
      "const ROOT = join(import.meta.dirname, '..')\n" +
      "const { files } = JSON.parse(readFileSync(join(ROOT, 'scripts/kernel-manifest.json'), 'utf8'))\n" +
      "for (const f of files) if (readFileSync(join(ROOT, f), 'utf8').includes('seq')) throw new Error(f)\n" +
      "import { parse } from '../src/parse.ts'\nvoid parse\n",
    'src/parse.ts': 'export const parse = 1\n',
  })
  assertGuiltyNotCleared(t, f, RULE, {
    guilty: ['src/server/kernel/oracle.ts', 'export const k = 1 // seq\n'],
    innocent: ['src/parse.ts', 'export const parse = 2\n'],
  })
})

// As docker-prod-smoke.sh -> lib/docker-mount-contract-probe.mts -> src/.../mount-manifest.ts.
test('a module of a program that only a shell script runs reaches the test that starts the script', t => {
  const SMOKE = 'tests/smoke.test.ts'
  const f = gateLaneFixture(t, {
    'src/mounts.ts': 'export const mounts = 0\n',
    'src/parse.ts': 'export const parse = 1\n',
    'scripts/lib/probe.mts':
      "import { mounts } from '../../src/mounts.ts'\nprocess.exitCode = mounts\n",
    'scripts/smoke.sh': 'node "$(dirname "$0")/lib/probe.mts"\n',
    [SMOKE]:
      "import { spawnSync } from 'node:child_process'\nimport { join } from 'node:path'\n" +
      "import { parse } from '../src/parse.ts'\nvoid parse\n" +
      "const SCRIPT = join(import.meta.dirname, '../scripts/smoke.sh')\n" +
      "if (spawnSync('bash', [SCRIPT]).status !== 0) throw new Error('smoke')\n",
  })
  assertGuiltyNotCleared(t, f, SMOKE, {
    guilty: ['src/mounts.ts', 'export const mounts = 1\n'],
    innocent: ['src/parse.ts', 'export const parse = 2\n'],
  })
})

// As tests/fixtures/c111-open-by-design/g4-corpus.mts loads its cases.
test('a case file reaches the test whose helper lists its folder', t => {
  const PRICES = 'tests/price-cases.test.ts'
  const CASE = 'tests/fixtures/prices/cases/a.json'
  const f = gateLaneFixture(t, {
    [CASE]: '{"ok":true}\n',
    // Another test names the file, so the search does not call its readers unknown.
    'tests/price-a.test.ts':
      "import { readFileSync } from 'node:fs'\nimport { join } from 'node:path'\n" +
      "const ROOT = join(import.meta.dirname, '..')\n" +
      `readFileSync(join(ROOT, '${CASE}'), 'utf8')\n`,
    'tests/fixtures/prices/load.mts':
      "import { readdirSync, readFileSync } from 'node:fs'\nimport { join, resolve } from 'node:path'\n" +
      'export const DIR = resolve(import.meta.dirname)\n' +
      'export function load(root: string = DIR): { ok: boolean }[] {\n' +
      "  const dir = join(root, 'cases')\n" +
      "  return readdirSync(dir).map(n => JSON.parse(readFileSync(join(dir, n), 'utf8')))\n}\n",
    'src/parse.ts': 'export const parse = 1\n',
    [PRICES]:
      "import { load } from './fixtures/prices/load.mts'\nimport { parse } from '../src/parse.ts'\nvoid parse\n" +
      "if (load().some(c => !c.ok)) throw new Error('price case')\n",
  })
  assertGuiltyNotCleared(t, f, PRICES, {
    guilty: [CASE, '{"ok":false}\n'],
    innocent: ['src/parse.ts', 'export const parse = 2\n'],
  })
})
