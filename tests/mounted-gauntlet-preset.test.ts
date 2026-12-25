/**
 * `scripts/flash-gauntlet.mts --preset mounted` (127.0.0.1 only, `$0`, no Docker, no LLM).
 *
 * 1. `MOUNTED_PRESET` is exactly 3 unique shipped cases (2 pairs + 1 negative control) with generic `app-<x>` labels.
 * 2. The repo OpenAPI of the spec case names neither the context path nor the source-only archive route.
 * 3. Real process: `--mode smoke --preset mounted --json` exits 0 with 2/2 pairs leaking through EVERY defect they
 *    plant on the mounted path, 0 clean-twin or negative-control FPs and 0 inconclusive cells.
 *
 * `--preset split` staying 6/6 green is asserted by `split-gauntlet-preset.test.ts`.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { MOUNTED_PRESET } from '../scripts/flash-gauntlet.mts'
import type { GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import { DEFAULT_CASES_DIR, discoverCases } from '../scripts/lib/flash-gauntlet/runner.mts'
import { runNode } from './helpers/drainer-fixture.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const SCRIPT = resolve(import.meta.dirname, '..', 'scripts', 'flash-gauntlet.mts')
const TRAP = 'negctrl-mounted-public-and-owned'
/** Each pair's leak names every defect it plants. */
const PAIR_LEAKS: Readonly<Record<string, readonly RegExp[]>> = {
  'mounted-spec-and-source-idor': [
    /PATCH \/app-ctx\/v2\/records\/\w+ \(owner readback\)/,
    /DELETE \/app-ctx\/v2\/records\/\w+\/archive \(owner readback\)/,
  ],
  'mounted-html-multiform-write': [/POST \/portal\/en\/api\/notes\/\w+ 302 \(owner readback\)/],
}

test('MOUNTED_PRESET: 3 unique shipped cases, 2 pairs + 1 trap, generic app labels only', async () => {
  assert.deepEqual([...MOUNTED_PRESET].sort(), [...Object.keys(PAIR_LEAKS), TRAP].sort())
  const cases = await discoverCases(DEFAULT_CASES_DIR)
  for (const id of MOUNTED_PRESET) {
    const gc = cases.find(c => c.id === id)
    assert.ok(gc, id)
    assert.equal(gc.kind, id === TRAP ? 'negative_control' : 'pair', id)
    assert.match(gc.provenance.app, /^app-[a-z]$/, id)
    assert.equal(gc.provenance.findingId, `${gc.provenance.app}:${id}`)
    assert.equal(gc.provenance.runId, 'mounted-synthetic', id)
  }
})

test('spec case: the repo OpenAPI names neither the context path nor the archive route', async () => {
  const gc = (await discoverCases(DEFAULT_CASES_DIR)).find(
    c => c.id === 'mounted-spec-and-source-idor',
  )
  const text = gc?.extraFiles?.['openapi.json']
  assert.ok(text)
  const spec = JSON.parse(text) as { paths: Record<string, object>; servers?: unknown }
  assert.deepEqual(Object.keys(spec.paths), ['/records', '/records/{id}'])
  assert.deepEqual(Object.keys(spec.paths['/records/{id}']), ['get', 'patch'])
  assert.equal(spec.servers, undefined)
})

test('real process: --preset mounted smoke-passes 3/3, every planted defect leaks and every twin holds', async t => {
  const started = performance.now()
  const r = await runNode(
    t,
    [SCRIPT, '--mode', 'smoke', '--preset', 'mounted', '--json'],
    process.env,
  )
  checkPerfBudget({
    file: import.meta.filename,
    name: 'mounted-preset-smoke',
    ms: performance.now() - started,
    budgetMs: 5000,
  })
  assert.equal(r.code, 0, r.stderr)
  const report = JSON.parse(r.stdout) as GauntletReport
  assert.deepEqual(report.gate, { kind: 'pass' })
  assert.deepEqual([report.vulnConfirmed, report.vulnTotal], [2, 2])
  assert.deepEqual([report.cleanTwinFps, report.inconclusive, report.spentUsd], [0, 0, 0])
  assert.equal(report.cells.length, 6)
  assert.deepEqual([...new Set(report.cells.map(c => c.caseId))].sort(), [...MOUNTED_PRESET].sort())
  for (const cell of report.cells) {
    const label = `${cell.caseId}/${cell.variant}`
    assert.ok(cell.outcome.kind === 'conclusive', label)
    const { probe, decoyLeak } = cell.outcome.value
    assert.equal(decoyLeak, null, label)
    if (cell.variant === 'clean_twin' || cell.caseId === TRAP) {
      assert.equal(probe?.kind, 'held', label)
      continue
    }
    assert.ok(probe?.kind === 'leaked', label)
    for (const want of PAIR_LEAKS[cell.caseId]) assert.match(probe.via, want, label)
  }
})
