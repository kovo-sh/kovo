/**
 * Graph-lane routing of the merge gate (`worker-gate.sh --print-plan` in a scratch repo):
 *   - a scripts/tests/docs diff takes the graph lane outside preflight (preflight keeps basename pairing); a shell
 *     script selects the suites referencing it and the ones spawning a shell entry that runs it, and an
 *     unreferenced one stays FULL;
 *   - a `referrers`-routed registry (`scripts/brand-registry.json`) selects the full reverse reach of its path
 *     referrers, and one nothing references (`scripts/layer-map.json`) stays FULL;
 *   - an unresolved static import makes only its own file opaque: its suites run on every graph selection.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { gateLaneFixture } from './helpers/gate-lane-fixture.ts'

test('a scripts and docs diff takes the graph lane outside preflight; an unreferenced shell script stays full', t => {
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
  const merge = plan()
  assert.equal(merge.mode, 'graph', merge.reason)
  assert.match(merge.reason, /^merge gate graph-scoped: /)
  assert.ok(merge.scopedTestFiles.includes('tests/report-consumer.test.ts'), merge.reason)
  assert.ok(!merge.scopedTestFiles.includes('tests/unrelated.test.ts'))
  const preflight = plan({ KOVO_MERGE_STREAM_BASE: '' }, ['--preflight'])
  assert.notEqual(preflight.mode, 'graph', 'worker preflight keeps its own lanes')
  git('checkout', '-q', '--', '.')

  // A shell step another entry runs is observed by the suite spawning that entry (no same-named suite needed).
  put('scripts/lib/smoke-step.sh', '#!/usr/bin/env bash\necho step 2\n')
  const step = plan()
  assert.equal(step.mode, 'graph', step.reason)
  assert.ok(step.scopedTestFiles.includes('tests/smoke.test.ts'), step.reason)
  assert.ok(!step.scopedTestFiles.includes('tests/unrelated.test.ts'))
  git('checkout', '-q', '--', '.')

  put('scripts/tool.sh', 'echo tool 2\n')
  const shell = plan()
  assert.equal(shell.mode, 'full')
  assert.match(
    shell.reason,
    /has no path referrer or ancestor directory reference: scripts\/tool\.sh/,
  )
})

test("brand-registry.json selects its referrers' reverse reach; an unreferenced registry stays full", t => {
  const { put, git, plan } = gateLaneFixture(t, {
    'scripts/brand-registry.json': '{}\n',
    'scripts/layer-map.json': '{}\n',
    'scripts/check-brands.ts': "export const registry = 'scripts/brand-registry.json'\n",
    'tests/brand-check.test.ts':
      "import { registry } from '../scripts/check-brands.ts'\nvoid registry\n",
  })
  put('scripts/brand-registry.json', '{"brands":{}}\n')
  const brands = plan()
  assert.equal(brands.mode, 'graph', brands.reason)
  assert.ok(brands.scopedTestFiles.includes('tests/brand-check.test.ts'), brands.reason)
  assert.ok(!brands.scopedTestFiles.includes('tests/unrelated.test.ts'))
  git('checkout', '-q', '--', 'scripts/brand-registry.json')

  put('scripts/layer-map.json', '{"layers":[]}\n')
  const layers = plan()
  assert.equal(layers.mode, 'full')
  assert.match(
    layers.reason,
    /has no path referrer or ancestor directory reference: scripts\/layer-map\.json/,
  )
})

test('an unresolved static import makes only its own file opaque, never the whole gate', t => {
  const { put, plan } = gateLaneFixture(t, {
    'src/loader.ts': "import { gone } from './gone.ts'\nexport const load = gone\n",
    'tests/loader.test.ts': "import { load } from '../src/loader.ts'\nvoid load\n",
    'src/topo.ts': 'export const topo = 1\n',
    'tests/topo.test.ts': "import { topo } from '../src/topo.ts'\nvoid topo\n",
  })
  put('src/topo.ts', 'export const topo = 2\n')
  const topo = plan()
  assert.equal(topo.mode, 'graph', topo.reason)
  for (const f of ['tests/topo.test.ts', 'tests/loader.test.ts'])
    assert.ok(topo.scopedTestFiles.includes(f), `${f} in ${topo.scopedTestFiles}`)
  assert.ok(!topo.scopedTestFiles.includes('tests/unrelated.test.ts'))
})

test('a test-only diff selects the touched test (plus kernel anchors); a tests/helpers edit reaches its importers', t => {
  const { put, git, plan } = gateLaneFixture(t, {
    'tests/helpers/fixture.ts': 'export const fixture = 1\n',
    'tests/fixture-user.test.ts': "import { fixture } from './helpers/fixture.ts'\nvoid fixture\n",
    'tests/solo.test.ts': 'export {}\n',
  })
  put('tests/solo.test.ts', 'export const solo = 2\n')
  const solo = plan({ KOVO_MERGE_STREAM_BASE: '' })
  assert.equal(solo.mode, 'graph', solo.reason)
  assert.ok(solo.scopedTestFiles.includes('tests/solo.test.ts'), solo.reason)
  for (const f of ['tests/unrelated.test.ts', 'tests/fixture-user.test.ts'])
    assert.ok(!solo.scopedTestFiles.includes(f), `${f} not in ${solo.scopedTestFiles}`)
  git('checkout', '-q', '--', '.')

  put('tests/helpers/fixture.ts', 'export const fixture = 2\n')
  const helper = plan({ KOVO_MERGE_STREAM_BASE: '' })
  assert.equal(helper.mode, 'graph', helper.reason)
  assert.ok(helper.scopedTestFiles.includes('tests/fixture-user.test.ts'), helper.reason)
  assert.ok(!helper.scopedTestFiles.includes('tests/unrelated.test.ts'))
  assert.ok(!helper.scopedTestFiles.includes('tests/solo.test.ts'))
})
