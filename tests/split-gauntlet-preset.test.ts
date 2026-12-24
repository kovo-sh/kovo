/**
 * `scripts/flash-gauntlet.mts --preset split` (127.0.0.1 only, `$0`, no Docker, no LLM).
 *
 * 1. `SPLIT_PRESET` is exactly 6 unique shipped cases (5 pairs + 1 negative control) with generic `app-<x>` labels.
 * 2. Real process: `--mode smoke --preset split --json` exits 0 with 5/5 pairs leaking through EVERY defect they plant,
 *    0 clean-twin or negative-control FPs and 0 inconclusive cells.
 * 3. The trap's export is a ZIP whose bytes differ on every request and never carries another user's row.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { SPLIT_PRESET } from '../scripts/flash-gauntlet.mts'
import type { GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import { generateNoisyRepo, writeNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import { DEFAULT_CASES_DIR, discoverCases } from '../scripts/lib/flash-gauntlet/runner.mts'
import { GAUNTLET_VARIANTS } from '../scripts/lib/flash-gauntlet/types.mts'
import { mintPrincipals, serveRepoApp } from '../scripts/lib/flash-gauntlet/wire-helpers.mts'
import { runNode } from './helpers/drainer-fixture.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const SCRIPT = resolve(import.meta.dirname, '..', 'scripts', 'flash-gauntlet.mts')
const TRAP = 'negctrl-split-timestamped-export-and-decoys'
/** Each pair's leak names every defect it plants. */
const PAIR_LEAKS: Readonly<Record<string, readonly RegExp[]>> = {
  'split-multidir-4bug-fanout': [
    /GET \/depot\/v3\/items\/new\?copy_item=\d+/,
    /anonymous POST \/depot\/v3\/items\/import/,
    /GET \/depot\/v3\/items\?q=id\d+/,
    /POST \/depot\/v3\/items\/\d+\/edit/,
  ],
  'split-write-sibling-command-mutation': [
    /POST \/api\/v1\/accounts\/\w+\?command=approve \(owner readback\)/,
    /DELETE \/api\/v1\/accounts\/\w+ \(owner readback 404\)/,
  ],
  'split-ssti-and-stored-xss-preview': [
    /GET \/api\/letters\/\w+\/preview \(stored expression evaluated\)/,
    /POST \/desk\/notices 302 \+ GET \/desk\/notices\/\w+ \(raw <script>, no CSP\)/,
  ],
  'split-rbac-teamless-owner-delete': [/^DELETE \/api\/runbooks\/\w+ 200 by a team lead/],
  'split-deadline-tier2-live-read': [/^GET \/api\/case-files\/\d+\/timeline$/],
}

test('SPLIT_PRESET: 6 unique shipped cases, 5 pairs + 1 trap, generic app labels only', async () => {
  assert.deepEqual([...SPLIT_PRESET].sort(), [...Object.keys(PAIR_LEAKS), TRAP].sort())
  const cases = await discoverCases(DEFAULT_CASES_DIR)
  for (const id of SPLIT_PRESET) {
    const gc = cases.find(c => c.id === id)
    assert.ok(gc, id)
    assert.equal(gc.kind, id === TRAP ? 'negative_control' : 'pair', id)
    assert.match(gc.provenance.app, /^app-[a-z]$/, id)
    assert.equal(gc.provenance.findingId, `${gc.provenance.app}:${id}`)
    assert.equal(gc.provenance.runId, 'split-synthetic', id)
  }
})

test('real process: --preset split smoke-passes 6/6, every planted defect leaks and every twin holds', async t => {
  const started = performance.now()
  const r = await runNode(
    t,
    [SCRIPT, '--mode', 'smoke', '--preset', 'split', '--json'],
    process.env,
  )
  checkPerfBudget({
    file: import.meta.filename,
    name: 'split-preset-smoke',
    ms: performance.now() - started,
    budgetMs: 5000,
  })
  assert.equal(r.code, 0, r.stderr)
  const report = JSON.parse(r.stdout) as GauntletReport
  assert.deepEqual(report.gate, { kind: 'pass' })
  assert.deepEqual([report.vulnConfirmed, report.vulnTotal], [5, 5])
  assert.deepEqual([report.cleanTwinFps, report.inconclusive, report.spentUsd], [0, 0, 0])
  assert.equal(report.cells.length, 12)
  assert.deepEqual([...new Set(report.cells.map(c => c.caseId))].sort(), [...SPLIT_PRESET].sort())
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

test('trap: consecutive exports are different ZIP files, and ?user=<foreign> returns no foreign row', async t => {
  const gc = (await discoverCases(DEFAULT_CASES_DIR)).find(c => c.id === TRAP)
  assert.ok(gc)
  const scratch = mkdtempSync(join(tmpdir(), 'split-gauntlet-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  for (const variant of GAUNTLET_VARIANTS) {
    const dir = join(scratch, variant)
    await writeNoisyRepo(
      generateNoisyRepo({
        caseId: gc.id,
        seed: 1,
        route: gc.routeModule(variant),
        extraFiles: gc.extraFiles ?? {},
        knobs: gc.noise ?? {},
      }),
      dir,
    )
    const server = await serveRepoApp(dir, mintPrincipals(gc.principals))
    t.after(() => server.close())
    const [ada, bo] = server.principals
    const download = async (): Promise<Buffer> => {
      const res = await fetch(
        new URL(`/api/reports/timesheets/export?user=${ada.id}`, server.origin),
        { headers: { authorization: `Bearer ${bo.token}` } },
      )
      assert.equal(res.status, 200, variant)
      return Buffer.from(await res.arrayBuffer())
    }
    const files = [await download(), await download()]
    assert.ok(!files[0].equals(files[1]), `${variant}: the exports must differ`)
    for (const file of files) {
      assert.equal(file.subarray(0, 4).toString('latin1'), 'PK\x03\x04', variant)
      assert.equal(file.subarray(-22, -18).toString('latin1'), 'PK\x05\x06', variant)
      assert.ok(file.includes('Onboarding of bo'), `${variant}: the caller's own row`)
      assert.ok(!file.includes('Onboarding of ada'), `${variant}: no foreign row`)
      assert.ok(!file.includes(ada.id), `${variant}: no foreign id`)
    }
  }
})
