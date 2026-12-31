/**
 * A repo-wide guard whose reach the gate's selection cannot bound (`unboundedReach`: here `git ls-files` over the repo,
 * then a read of every listed file) may observe a touched kernel file without any graph edge. gate-kernel-clear.mts
 * promises that "a test with an unknown dependency ... is not clear", so such a guard stays on a pool node. The real
 * selection and guard scan run over the scratch repo of helpers/mac-gate-rig.ts.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { kernelClearOf } from '../scripts/lib/gate-kernel-clear.mts'
import { computeImpactedTests, importGraphSession } from '../scripts/lib/test-impact.ts'
import { macGateRig } from './helpers/mac-gate-rig.ts'
import { FILES } from './helpers/tests-only-fanout-rig.ts'

const KERNEL = 'src/server/kernel/a.ts'
const ORDINARY = FILES[5]!
const OPAQUE = FILES[6]!
const IMPORTER = FILES[7]!
const GUARD = FILES[8]!

/** Its verdict depends on the text of every tracked source, the kernel file included. */
const GUARD_SOURCE = `import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
const ROOT = join(import.meta.dirname, '..')
test('no tracked source has a marker', () => {
  const tracked = execFileSync('git', ['ls-files', '-z'], { cwd: ROOT, encoding: 'utf8' }).split('\\0')
  for (const f of tracked.filter(p => p.endsWith('.ts')))
    assert.ok(!readFileSync(join(ROOT, f), 'utf8').includes('FORBIDDEN' + '_MARKER'), f)
})
`

test('a guard of unbounded reach is not clear of a touched kernel file', async t => {
  const rig = macGateRig(t)
  const base = rig.tip()
  rig.batch({
    [KERNEL]: 'export const a = 1\n',
    [GUARD]: GUARD_SOURCE,
    [IMPORTER]: `import { a } from '../${KERNEL}'\nexport const b = a\n`,
    [OPAQUE]: "const name = process.argv[2] ?? ''\nawait import(name)\n",
  })
  // Premise: the selection itself knows that no edge bounds this guard, and selects it only as always-on.
  const graphs = importGraphSession()
  assert.deepEqual(graphs.guards(rig.local).unboundedReach, [GUARD])
  const impact = computeImpactedTests(rig.local, [KERNEL], {
    maxClosureRatio: 1,
    kernelScope: 'pre-enqueue-closure',
    env: {},
    graphs,
  })
  assert.equal(impact.mode, 'scoped', impact.reason)
  assert.ok(impact.alwaysOnTests.includes(GUARD))

  const clear = await kernelClearOf(rig.local, base, FILES)
  assert.ok(clear.kind === 'read', JSON.stringify(clear))
  assert.ok(clear.files.includes(ORDINARY), 'control: an ordinary test is clear')
  assert.ok(!clear.files.includes(IMPORTER), 'control: an importer of the kernel file is not')
  assert.ok(!clear.files.includes(OPAQUE), 'control: an unresolved import is not')
  assert.ok(!clear.files.includes(GUARD), `unbounded guard ${GUARD} counts as clear of ${KERNEL}`)
})
