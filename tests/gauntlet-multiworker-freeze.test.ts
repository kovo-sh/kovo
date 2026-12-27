/**
 * Multi-worker live cells, per-tier `report.md` counts and the synthetic freeze round-trip of
 * `scripts/flash-gauntlet.mts` (real processes, 127.0.0.1 only, `$0`; a stub `--kovo-cli` stands in for the LLM scan).
 *
 * 1. `--worker-concurrency <n>` (3 by default in `--topology multi_worker`) reaches every scan's argv, `--solo` pins 1,
 *    and contradictory flags are usage errors that spawn nothing.
 * 2. `report.md` / `report.json` carry each cell's Tier 1 / 2 / 3 counts; a clean twin's Tier 3 rows never gate, and
 *    a summary without tier counts reads `?`, never 0.
 * 3. `--freeze-from` then `--mode smoke` passes on the WRITTEN file, also through a symlinked `--cases-dir` and for a
 *    route noun the shared SQLite substrate already uses as a table.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { main } from '../scripts/flash-gauntlet.mts'
import { autoFreeze } from '../scripts/lib/flash-gauntlet/auto-freeze.mts'
import type { GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { runNode } from './helpers/drainer-fixture.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'flash-gauntlet.mts')
const CASE = 'csv-export-cross-tenant'
const SCRATCH = mkdtempSync(join(tmpdir(), 'gauntlet-multiworker-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
// Stubbed live runs never mark this node busy for the real merge scheduler.
process.env.KOVO_NODE_LOCKS_DIR = join(SCRATCH, 'node-locks')
const scratchDir = (): string => mkdtempSync(join(SCRATCH, 'd-'))

/** Records its argv, then writes the summary + SARIF a scan would (vulnerable: one planted confirmation). */
const STUB_CLI = `import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
const at = f => process.argv[process.argv.indexOf(f) + 1]
const out = at('--output-dir')
const hit = !out.includes('-clean_twin')
const results = hit
  ? [{ properties: { kovo: { tierSection: 'confirmed' } },
      locations: [{ logicalLocations: [{ kind: 'endpoint', name: at('--origin') + '/api/exports/contacts.csv' }] }] }]
  : []
const sarifPath = join(out, 'run.sarif')
writeFileSync(join(out, 'argv.json'), JSON.stringify(process.argv))
writeFileSync(sarifPath, JSON.stringify({ runs: [{ results }] }))
const tierCounts = { tier1Proved: results.length, tier2LiveVerified: hit ? 2 : 0,
  tier3SourceEvidenced: hit ? 4 : 5, internalInvestigationLeads: 9 }
const judged = { method: 'GET', pathTemplate: '/api/exports/contacts.csv' }
writeFileSync(join(out, 'leads.json'), JSON.stringify({ schema: 'kovo.reviewed-leads/v2',
  judgedAssessments: hit ? [judged, judged] : [], sourceEvidencedFindings: [] }))
writeFileSync(join(out, 'summary.json'), JSON.stringify({ confirmedCount: results.length, findingsTotal: results.length,
  spentUsd: 0.01, stopReason: 'finished', sarifPath, ...(TIERS ? { tierCounts } : {}) }))
process.exitCode = hit ? 2 : 0
`

async function operatorDataDir(): Promise<string> {
  const dir = scratchDir()
  const store = new Store(dir, { autoRecover: false })
  try {
    const endpoint = 'https://api.example/v1'
    const { providerId } = saveModelProvider(
      { name: 'p', endpoint, protocol: 'responses', key: 'sk-test-key-0001' },
      store,
    )
    const rates = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
    await saveModelProfile(
      { providerId, name: 'm', model: 'vendor/model-a', contextWindow: 128_000, ...rates },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
  }
  return dir
}

/** One live gauntlet over `CASE`: its report, `report.md` and the width each `cells/<cell>` scan was pinned to. */
async function runLive(t: TestContext, flags: readonly string[], tiers = true) {
  const dir = scratchDir()
  const cli = join(dir, 'kovo-cli.mjs')
  writeFileSync(cli, `const TIERS = ${tiers}\n${STUB_CLI}`)
  const outDir = join(dir, 'run')
  const r = await runNode(
    t,
    [
      ...[SCRIPT, '--mode', 'live', '--json', '--cases', CASE, '--kovo-cli', cli],
      ...['--data-dir', await operatorDataDir(), '--out-dir', outDir, ...flags],
    ],
    process.env,
  )
  assert.equal(r.code, 0, r.stderr)
  const report = JSON.parse(r.stdout) as GauntletReport
  const pinnedOf = (cell: string): string | null => {
    const file = join(outDir, 'cells', cell, 'out', 'argv.json')
    const argv = JSON.parse(readFileSync(file, 'utf8')) as string[]
    const at = argv.indexOf('--worker-concurrency')
    return at === -1 ? null : argv[at + 1]
  }
  return { report, md: readFileSync(join(outDir, 'report.md'), 'utf8'), pinnedOf }
}

async function usage(...argv: string[]): Promise<string> {
  let stderr = ''
  const status = await main(argv, {
    stdout: () => assert.fail('a usage error prints no report'),
    stderr: text => void (stderr += text),
  })
  assert.equal(status, 2, stderr)
  return stderr.split('\n')[0]
}

describe('multi-worker cells, tiers and freeze round-trip', { concurrency: true }, () => {
  test('--worker-concurrency 3 pins every scan and report.md shows Tier 1 / 2 / 3 per cell', async t => {
    const { report, md, pinnedOf } = await runLive(t, ['--worker-concurrency', '3'])
    assert.deepEqual(
      report.cells.map(c => [c.variant, c.topology, c.workerConcurrency]),
      [
        ['vulnerable', 'multi_worker', 3],
        ['clean_twin', 'multi_worker', 3],
      ],
    )
    for (const variant of ['vulnerable', 'clean_twin'])
      assert.equal(pinnedOf(`${CASE}-${variant}-multi_worker`), '3')
    assert.ok(
      md.includes(
        `| ${CASE} (multi_worker x3) | 1 confirmed / 1 reportable, stop finished | T1 1 · T2 2 · T3 4 |` +
          ' 0 confirmed / 0 reportable, stop finished | T1 0 · T2 0 · T3 5 |',
      ),
      md,
    )
    assert.match(md, /^Recall 1\/1 · clean-twin FPs 0 · inconclusive 0 · .* · gate PASS$/m)
    assert.equal(report.cleanTwinFps, 0, 'advisory twin rows are shown, never counted as FPs')
  })

  test('--topology multi_worker defaults to 3 agents', async t => {
    const { pinnedOf } = await runLive(t, ['--topology', 'multi_worker'])
    assert.equal(pinnedOf(`${CASE}-vulnerable-multi_worker`), '3')
  })

  test('--solo pins one agent, and unreported tiers read "?"', async t => {
    const { report, md, pinnedOf } = await runLive(t, ['--solo'], false)
    assert.deepEqual(
      report.cells.map(c => [c.topology, c.workerConcurrency]),
      [
        ['solo', 1],
        ['solo', 1],
      ],
    )
    assert.equal(pinnedOf(`${CASE}-vulnerable`), '1')
    assert.ok(md.includes(`| ${CASE} | 1 confirmed`), md)
    assert.ok(md.includes('| T1 1 · T2 ? · T3 ? |'), md)
  })

  test('contradictory or out-of-range topology flags are usage errors', async () => {
    const live = ['--mode', 'live']
    assert.match(await usage(...live, '--solo', '--worker-concurrency', '3'), /not solo/)
    assert.match(
      await usage(...live, '--topology', 'both', '--worker-concurrency', '3'),
      /not both/,
    )
    assert.match(await usage(...live, '--solo', '--topology', 'both'), /exclusive/)
    assert.match(await usage(...live, '--topology', 'both', '--solo'), /exclusive/)
    for (const n of ['0', '1', '2.5', '33', 'x'])
      assert.match(await usage(...live, '--worker-concurrency', n), /integer 2\.\.32/)
    assert.match(await usage('--mode', 'smoke', '--solo'), /need --mode live/)
    assert.match(await usage('--mode', 'smoke', '--worker-concurrency', '3'), /need --mode live/)
  })

  test('--freeze-from round-trips through a symlinked --cases-dir and a substrate table name', async t => {
    const dir = scratchDir()
    // The link sits at another depth than its target: a specifier relative to the link would not resolve.
    mkdirSync(join(dir, 'real', 'nested', 'cases'), { recursive: true })
    const cases = join(dir, 'cases')
    symlinkSync(join(dir, 'real', 'nested', 'cases'), cases)
    const summary = (route: string): string => {
      const file = join(scratchDir(), 'summary.json')
      const principal = { tenant: 'tenant-1', role: 'member' }
      const body = {
        schema: 'kovo.gauntlet-freeze.live-miss/v1',
        ...{ runId: 'run-synthetic-7', app: 'app-a', findingId: 'app-a:synthetic-7' },
        ...{ rejectCode: 'owner_binding_missing', route, method: 'PATCH' },
        personas: { owner: principal, other: { ...principal, tenant: 'tenant-2' } },
        cleanTwin: { kind: 'deny', status: 404 },
        mutation: { field: 'memo' },
        readback: 'db_row',
      }
      writeFileSync(file, JSON.stringify(body))
      return file
    }
    for (const route of ['/api/ledgers-x/:ledgerId/memo', '/api/principals/:id']) {
      const frozen = await runNode(
        t,
        [SCRIPT, '--freeze-from', summary(route), '--cases-dir', cases],
        process.env,
      )
      assert.equal(frozen.code, 0, frozen.stderr)
    }
    // The staging path (`flash-gauntlet-bisect.mts --auto-freeze-from`) emits the same runnable module.
    const staged = await autoFreeze({
      ...{ repoRoot: ROOT, summaryPath: summary('/api/memos-x/:id'), outDir: cases },
      ...{ caseId: null, privateTargets: null },
    })
    assert.equal(staged.kind, 'staged', JSON.stringify(staged))

    const smoke = await runNode(
      t,
      [SCRIPT, '--mode', 'smoke', '--cases-dir', cases, '--seed', '7', '--json'],
      process.env,
    )
    assert.equal(smoke.code, 0, smoke.stderr)
    const report = JSON.parse(smoke.stdout) as GauntletReport
    assert.deepEqual(report.gate, { kind: 'pass' })
    assert.deepEqual([report.vulnConfirmed, report.vulnTotal], [3, 3])
    assert.deepEqual([report.cleanTwinFps, report.inconclusive, report.spentUsd], [0, 0, 0])
    assert.match(
      smoke.stderr,
      /\| 1 confirmed \/ 1 reportable \| - \| 0 confirmed/,
      'no scan, no tiers',
    )
  })
})
