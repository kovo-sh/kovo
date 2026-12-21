/**
 * A changed TP scenario record (`tests/parity/tp-scenarios/<file>.json`) keeps its scoped data route (the scenario
 * floor suite) AND seeds every walker of `tests/parity/tp-scenarios`, detected from the import graph's directory
 * references (no hand-written list): the clean-twin fuzzer CLI's suite (through `scripts/kernel-clean-twin-fuzzer.mts`
 * naming the directory) and the recall-stack suites (through a tests/ helper walking it). A scripts-only change that
 * walks no scenario selects none of them. Hermetic mini-repo under the OS temp dir.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { computeImpactedTests, type ImpactResult } from '../scripts/lib/test-impact.ts'

const SCENARIO = 'tests/parity/tp-scenarios/x.json'
const FLOOR = 'tests/check-tp-scenarios-floor.test.ts'
const FUZZER_CLI = 'scripts/kernel-clean-twin-fuzzer.mts'
const FUZZER_TEST = 'tests/kernel-clean-twin-fuzzer.test.ts'
const STACKS_TEST = 'tests/recall-fixture-stacks.test.ts'
const OTHER_SCRIPT = 'scripts/unrelated-tool.mts'
const OTHER_TEST = 'tests/unrelated-tool.test.ts'
const WALKERS = [FUZZER_TEST, STACKS_TEST]

function write(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content)
}
const T = (body: string): string =>
  `import { test } from 'node:test'\n${body}\ntest('x', () => {})\n`

function fixture(t: { after: (fn: () => void) => void }): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-tp-scenario-walkers-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  write(root, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [] }))
  write(root, SCENARIO, JSON.stringify({ id: 'x', status: 'active' }))
  write(root, FLOOR, T(''))
  write(
    root,
    FUZZER_CLI,
    "import { readdirSync } from 'node:fs'\nconst SCENARIOS_REL = 'tests/parity/tp-scenarios'\n" +
      'export const seeds = () => readdirSync(SCENARIOS_REL)\n',
  )
  write(root, FUZZER_TEST, T("import { seeds } from '../scripts/kernel-clean-twin-fuzzer.mts'\nvoid seeds"))
  write(
    root,
    'tests/helpers/tp-scenarios/catalog.ts',
    "import { readdirSync } from 'node:fs'\nexport const catalog = () => readdirSync('tests/parity/tp-scenarios')\n",
  )
  write(root, STACKS_TEST, T("import { catalog } from './helpers/tp-scenarios/catalog.ts'\nvoid catalog"))
  write(root, OTHER_SCRIPT, 'export const tool = 1\n')
  write(root, OTHER_TEST, T("import { tool } from '../scripts/unrelated-tool.mts'\nvoid tool"))
  for (let i = 0; i < 10; i++) write(root, `tests/unrelated-${i}.test.ts`, T(''))
  return root
}

const impact = (root: string, changed: string[]): ImpactResult =>
  computeImpactedTests(root, changed, {
    env: {},
    kernelScope: 'pre-enqueue-closure',
    maxClosureRatio: 1,
  })

describe('test selection: TP scenario records seed the scenario directory walkers', () => {
  test('a changed scenario record selects the floor suite and every scenario walker', t => {
    const r = impact(fixture(t), [SCENARIO])
    assert.equal(r.mode, 'scoped', r.reason)
    for (const want of [FLOOR, ...WALKERS]) assert.ok(r.selectedTests.includes(want), `${want}: ${r.reason}`)
    assert.ok(!r.selectedTests.includes(OTHER_TEST), r.reason)
    assert.ok(!r.selectedTests.includes('tests/unrelated-0.test.ts'), r.reason)
  })

  test('a scripts-only change selects no scenario walker', t => {
    const r = impact(fixture(t), [OTHER_SCRIPT])
    assert.equal(r.mode, 'scoped', r.reason)
    assert.ok(r.selectedTests.includes(OTHER_TEST), r.reason)
    for (const skip of [FLOOR, ...WALKERS]) assert.ok(!r.selectedTests.includes(skip), `${skip}: ${r.reason}`)
  })
})
