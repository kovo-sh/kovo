/**
 * The plan of a real `worker-gate.sh --print-plan` in a scratch repo: every diff of a gate but a docs-only one runs the tests
 * near the change (`scripts/lib/gate-graph-select.mts`; the rule itself is tested in
 * tests/test-impact-precision-routing.test.ts), while `--preflight` keeps its own plan:
 *   - a scripts and docs diff, a shell step that another script runs, a config file among the documents;
 *   - a changed browser suite runs, though the list of fast tests does not hold it;
 *   - an edited or deleted kernel test runs the kernel tests, a new one runs itself;
 *   - a changed program runs the test that starts it, also through a script or a shell script;
 *   - a file the kernel imports runs the kernel tests, though the manifest does not list it;
 *   - an edit to the fast test runner runs everything.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { gateLaneFixture, type GatePlan } from './helpers/gate-lane-fixture.ts'

const UNRELATED = 'tests/unrelated.test.ts'

/** The plan takes the graph lane, runs every test of `runs`, and leaves out `skips` and the unrelated test. */
function assertRuns(plan: GatePlan, runs: readonly string[], skips: readonly string[] = []): void {
  assert.equal(plan.mode, 'graph', plan.reason)
  for (const f of runs) assert.ok(plan.scopedTestFiles.includes(f), `${f}: ${plan.reason}`)
  for (const f of [...skips, UNRELATED])
    assert.ok(!plan.scopedTestFiles.includes(f), `not ${f}: ${plan.reason}`)
}

describe('gate lane plan routing', { concurrency: true }, () => {
  test('a scripts and docs diff, and a shell step another script runs', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'scripts/lib/report.mts': 'export const report = 1\n',
      'tests/report-consumer.test.ts':
        "import { report } from '../scripts/lib/report.mts'\nvoid report\n",
      'scripts/smoke.sh': '#!/usr/bin/env bash\nbash scripts/lib/smoke-step.sh\n',
      'scripts/lib/smoke-step.sh': '#!/usr/bin/env bash\necho step\n',
      'tests/smoke.test.ts': "export const entry = 'scripts/smoke.sh'\n",
      'scripts/tool.sh': 'echo tool\n',
    })
    put('scripts/lib/report.mts', 'export const report = 2\n')
    put('plans/report-note.md', '# note\n')
    const merge = await plan()
    assert.match(merge.reason, /^merge gate near tests: /)
    assertRuns(merge, ['tests/report-consumer.test.ts'])
    const preflight = await plan({ KOVO_MERGE_STREAM_BASE: '' }, ['--preflight'])
    assert.notEqual(preflight.mode, 'graph', 'worker preflight keeps its own lanes')
    git('checkout', '-q', '--', '.')

    put('scripts/lib/smoke-step.sh', '#!/usr/bin/env bash\necho step 2\n')
    assertRuns(await plan(), ['tests/smoke.test.ts'])
    git('checkout', '-q', '--', '.')

    put('scripts/tool.sh', 'echo tool 2\n')
    assertRuns(await plan(), [], ['tests/smoke.test.ts'])
  })

  test('registries and a config file among the documents run their readers, not everything', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'scripts/brand-registry.json': '{}\n',
      'scripts/check-brands.ts': "export const registry = 'scripts/brand-registry.json'\n",
      'tests/brand-check.test.ts':
        "import { registry } from '../scripts/check-brands.ts'\nvoid registry\n",
      'docs/guide/data/generated.json': '{}\n',
      'tests/guide-data.test.ts': "export const data = 'docs/guide/data/generated.json'\n",
      'docs/guide/start.md': '# start\n',
    })
    put('scripts/brand-registry.json', '{"brands":{}}\n')
    assertRuns(await plan(), ['tests/brand-check.test.ts'])
    git('checkout', '-q', '--', '.')

    put('docs/guide/data/generated.json', '{"pages":[]}\n')
    assertRuns(await plan(), ['tests/guide-data.test.ts'], ['tests/brand-check.test.ts'])
    git('checkout', '-q', '--', '.')

    put('docs/guide/start.md', '# start here\n')
    assert.equal((await plan()).mode, 'docs-only')
  })

  test('a changed test, a changed browser suite, and a changed test helper', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'tests/helpers/fixture.ts': 'export const fixture = 1\n',
      'tests/fixture-user.test.ts':
        "import { fixture } from './helpers/fixture.ts'\nvoid fixture\n",
      'tests/solo.test.ts': 'export {}\n',
      'tests/ui/page.test.ts': 'export {}\n',
    })
    put('tests/solo.test.ts', 'export const solo = 2\n')
    put('tests/ui/page.test.ts', 'export const page = 2\n')
    const solo = await plan({ KOVO_MERGE_STREAM_BASE: '' })
    assertRuns(
      solo,
      ['tests/solo.test.ts', 'tests/ui/page.test.ts'],
      ['tests/fixture-user.test.ts'],
    )
    assert.match(solo.reason, /; changed suites outside the fast list: tests\/ui\/page\.test\.ts$/)
    git('checkout', '-q', '--', '.')

    put('tests/helpers/fixture.ts', 'export const fixture = 2\n')
    const helper = await plan({ KOVO_MERGE_STREAM_BASE: '' })
    assertRuns(helper, ['tests/fixture-user.test.ts'], ['tests/solo.test.ts'])
  })

  test('an edited or deleted kernel test runs the kernel tests, a new one runs itself', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'tests/kernel-guards.test.ts': 'export {}\n',
      'tests/tagged.test.ts': '// @kernel\nexport {}\n',
    })
    const kernelTests = ['tests/oracle.test.ts', 'tests/kernel-parity-pin.test.ts']
    put('tests/kernel-guards.test.ts', 'export const edited = 1\n')
    const named = await plan()
    assert.match(
      named.reason,
      /^merge gate kernel tests for kernel test tests\/kernel-guards\.test/,
    )
    assertRuns(named, [...kernelTests, 'tests/kernel-guards.test.ts', 'tests/tagged.test.ts'])
    git('checkout', '-q', '--', '.')

    // The edit takes the tag away: the version in the base still has it.
    put('tests/tagged.test.ts', 'export const edited = 1\n')
    assertRuns(await plan(), [...kernelTests, 'tests/tagged.test.ts'])
    git('checkout', '-q', '--', '.')

    put('tests/kernel-new.test.ts', 'export {}\n')
    assertRuns(await plan(), ['tests/kernel-new.test.ts'], ['tests/oracle.test.ts'])
    git('clean', '-qf', 'tests')

    git('rm', '-q', 'tests/kernel-guards.test.ts')
    assertRuns(await plan(), kernelTests)
  })

  /** A test that starts the program `path` (relative to `tests/`) in a child process, and is its only test. */
  const STARTS = (path: string): string =>
    "import { spawnSync } from 'node:child_process'\n" +
    "import { join } from 'node:path'\n" +
    "import { test } from 'node:test'\n" +
    `const PROGRAM = join(import.meta.dirname, '${path}')\n` +
    "test('runs', () => { spawnSync(process.execPath, [PROGRAM]) })\n"

  for (const [what, file] of [
    ['a child program among the test helpers', 'tests/helpers/claim-child.mts'],
    ['a tool command', 'tools/viewer/collect/cli.mts'],
    ['the shipped CLI', 'packages/cli/bin/app.mjs'],
    ['a worker entry', 'src/server/graph/worker-entry.ts'],
  ] as const)
    test(`${what} runs the test that starts it`, async t => {
      const { put, plan } = gateLaneFixture(t, {
        [file]: 'console.log(1)\n',
        'tests/starts-it.test.ts': STARTS(
          file.startsWith('tests/') ? `./${file.slice(6)}` : `../${file}`,
        ),
      })
      put(file, 'console.log(2)\n')
      assertRuns(await plan(), ['tests/starts-it.test.ts'])
    })

  test('a module of a script, tested by starting the script', async t => {
    const { put, plan } = gateLaneFixture(t, {
      'scripts/lib/export-rows.mts': 'export const rows = 1\n',
      'scripts/export.mjs': "import { rows } from './lib/export-rows.mts'\nconsole.log(rows)\n",
      'tests/export-rows.test.ts': STARTS('../scripts/export.mjs'),
    })
    put('scripts/lib/export-rows.mts', 'export const rows = 2\n')
    assertRuns(await plan(), ['tests/export-rows.test.ts'])
  })

  test('a module that a shell script runs, tested by starting the shell script', async t => {
    const { put, plan } = gateLaneFixture(t, {
      'scripts/lib/self-check-run.mts': 'console.log(1)\n',
      'scripts/self-check.sh': '#!/usr/bin/env bash\nnode scripts/lib/self-check-run.mts\n',
      // Another tested script names the module too.
      'scripts/lib/phases.mts': "export const runner = 'scripts/lib/self-check-run.mts'\n",
      'tests/phases.test.ts': "import { runner } from '../scripts/lib/phases.mts'\nvoid runner\n",
      'tests/self-check.test.ts': STARTS('../scripts/self-check.sh'),
    })
    put('scripts/lib/self-check-run.mts', 'console.log(2)\n')
    assertRuns(await plan(), ['tests/self-check.test.ts'], ['tests/phases.test.ts'])
  })

  test('a file the kernel imports, though the manifest does not list it, runs the kernel tests', async t => {
    const { put, plan } = gateLaneFixture(t, {
      'src/server/terminal.ts': 'export const terminal = 1\n',
      'src/server/kernel/oracle.ts':
        "import { terminal } from '../terminal.ts'\nexport const k = terminal\n",
      'tests/kernel-verdicts.test.ts': 'export {}\n',
    })
    put('src/server/terminal.ts', 'export const terminal = 2\n')
    assertRuns(await plan(), ['tests/kernel-verdicts.test.ts'])
  })

  test('an edit to the fast test runner runs everything; one to the picker or the gate does not', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'scripts/run-fast-tests.mjs': 'export const runner = 1\n',
      'scripts/lib/test-impact-session.ts': 'export const session = 1\n',
      'tests/session-reader.test.ts':
        "import { session } from '../scripts/lib/test-impact-session.ts'\nvoid session\n",
    })
    put('scripts/run-fast-tests.mjs', 'export const runner = 2\n')
    const runner = await plan()
    assert.equal(runner.mode, 'full')
    assert.match(runner.reason, /touches fast test runner: scripts\/run-fast-tests\.mjs$/)
    git('checkout', '-q', '--', '.')

    put('scripts/lib/test-impact-session.ts', 'export const session = 2\n')
    assertRuns(await plan(), ['tests/session-reader.test.ts'])
  })
})
