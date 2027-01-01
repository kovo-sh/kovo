/**
 * The plan of a real `worker-gate.sh --print-plan` in a scratch repo: every diff of a gate but a docs-only one runs the tests
 * near the change (`scripts/lib/gate-graph-select.mts`; the rule itself is tested in
 * tests/test-impact-precision-routing.test.ts), while `--preflight` keeps its own plan:
 *   - a scripts and docs diff, a shell step that another script runs, a config file among the documents;
 *   - a changed browser suite runs, though the list of fast tests does not hold it;
 *   - an edited or deleted kernel test runs the kernel tests, a new one runs itself;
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
