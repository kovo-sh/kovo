/**
 * Miss forensics and the `--preset scale` repos of `scripts/flash-gauntlet.mts` (127.0.0.1 only, `$0`, no Docker, no LLM).
 *
 * 1. Real process, `--mode live`: only the LLM-backed scan is a stub `--kovo-cli`. It writes the rows a scan records into
 *    the very store the runner seeded (`cells/<cell>/out/data/kovo.sqlite`, the real `Store` schema), and `report.md` /
 *    `report.json` carry the top 3 `(oracle, failedStage, reasonCode, count)` plus activation counters. A 0-confirmed
 *    vulnerable cell is always inspected; `--inspect-misses` adds the off-route-only and inconclusive cells.
 * 2. A store that cannot be summarized is named `unavailable`, and `--inspect-misses` without `--mode live` is usage.
 * 3. `--preset scale` smoke: every pair leaks, 0 decoy leaks, 0 clean-twin FPs (`--preset nasty` has its own file,
 *    `nasty-gauntlet-expansion.test.ts`).
 * 4. The scaled repos: exact file counts, and `openapi.json` documents exactly the 500 operations the app mounts.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { main } from '../scripts/flash-gauntlet.mts'
import type { GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import { inspectMiss } from '../scripts/lib/flash-gauntlet/inspect-misses.mts'
import { generateNoisyRepo, writeNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import {
  DEFAULT_CASES_DIR,
  discoverCases,
  interruptGauntlet,
} from '../scripts/lib/flash-gauntlet/runner.mts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { runNode } from './helpers/drainer-fixture.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'flash-gauntlet.mts')
const SCRATCH = mkdtempSync(join(tmpdir(), 'flash-gauntlet-misses-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
// Stubbed live runs never mark this node busy for the real merge scheduler.
process.env.KOVO_NODE_LOCKS_DIR = join(SCRATCH, 'node-locks')

/** What the stub scan does with each case's vulnerable cell; every clean twin concludes silent. */
const SILENT = 'csv-export-cross-tenant'
const OFF_ROUTE = 'silent-204-cross-tenant-write'
const CRASHED = 'canaryless-multileaf-approve'

/** An operator data dir with one enabled profile (the runner copies its rows, never its key). */
async function operatorDataDir(): Promise<string> {
  const dir = mkdtempSync(join(SCRATCH, 'operator-'))
  const store = openPrimedStore(dir)
  try {
    const { providerId } = saveModelProvider(
      { name: 'p', endpoint: 'https://api.example/v1', protocol: 'responses', key: 'sk-test-0001' },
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

/** The scan stand-in: records one run's rejected attempts in the seeded store, then writes the summary. */
const STUB_CLI = `import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
const at = f => process.argv[process.argv.indexOf(f) + 1]
const out = at('--output-dir')
if (out.includes('${CRASHED}-vulnerable')) process.exit(1)
const db = new DatabaseSync(join(out, 'data', 'kovo.sqlite'), { enableForeignKeyConstraints: false })
db.prepare(\`INSERT INTO runs (id, project_id, workspace_id, original_goal, goal, goal_revision, scope_revision,
  coordinator_id, phase, status, approved_persona_ids, candidates, approved, created_at)
  VALUES ('run-a', 'p', 'w', '', '', 1, 1, 'c', 'complete', 'complete', '[]', '[]', '[]', 1)\`).run()
const event = db.prepare("INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at) VALUES ('w', 'run-a', ?, '', ?, 1)")
const reject = (n, oracleId, vulnClass, failedStage, rejectClass) => {
  for (let i = 0; i < n; i += 1)
    event.run('v9.option7.verify_result', JSON.stringify({ verified: false, oracleId, vulnClass, failedStage, rejectClass }))
}
// Nine classes seen twice crowd the two halves of one tuple (split by vulnClass, once each) out of a top-8 cut.
for (let i = 0; i < 9; i += 1) reject(2, 'universal', null, 'stage_' + i, 'code_' + i)
reject(1, 'tenancy_canary', 'idor', 'canary_binding', 'canary_unbound')
reject(1, 'tenancy_canary', 'bola', 'canary_binding', 'canary_unbound')
reject(1, 'tenancy_canary', 'bfla', 'canary_binding', 'canary_unbound')
event.run('v9.lead.settled', JSON.stringify({ evaluated: 1, admitted: 0, persisted: 0 }))
const kis = db.prepare("INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, outcome, reason_code, snapshot_json, created_at) VALUES (?, 'run-a', ?, 'access_control', 'rejected', 'missing_role_restriction_premise', '{}', '')")
for (let i = 0; i < 4; i += 1) kis.run('kis-' + i, i)
db.close()
const results = out.includes('${OFF_ROUTE}-vulnerable')
  ? [{ properties: { kovo: { tierSection: 'confirmed' } },
      locations: [{ logicalLocations: [{ kind: 'endpoint', name: at('--origin') + '/api/me' }] }] }]
  : []
const sarifPath = join(out, 'run.sarif')
writeFileSync(sarifPath, JSON.stringify({ runs: [{ results }] }))
writeFileSync(join(out, 'summary.json'), JSON.stringify({ confirmedCount: results.length,
  findingsTotal: results.length, spentUsd: 0.01, stopReason: 'finished', sarifPath }))
process.exitCode = results.length > 0 ? 2 : 0
`

/** The CLI's `main` in this process, its interrupt handlers removed again. */
async function runMain(...argv: string[]) {
  let stdout = ''
  let stderr = ''
  try {
    const status = await main(argv, {
      stdout: text => void (stdout += text),
      stderr: text => void (stderr += text),
    })
    return { status, stdout, stderr }
  } finally {
    process.off('SIGINT', interruptGauntlet)
    process.off('SIGTERM', interruptGauntlet)
  }
}

/** The spawned script (real exit code), async so the concurrent tests keep running. */
const scriptRunner =
  (t: TestContext) =>
  async (...argv: string[]) => {
    const { code, stdout, stderr } = await runNode(t, [SCRIPT, ...argv], process.env)
    return { status: code, stdout, stderr }
  }

async function runLive(
  run: typeof runMain | ReturnType<typeof scriptRunner>,
  dataDir: string,
  extra: readonly string[],
) {
  const dir = mkdtempSync(join(SCRATCH, 'live-'))
  const cli = join(dir, 'kovo-cli.mjs')
  writeFileSync(cli, STUB_CLI)
  const outDir = join(dir, 'run')
  const r = await run(
    ...['--mode', 'live', '--json', '--cases', [SILENT, OFF_ROUTE, CRASHED].join(',')],
    ...['--concurrency', '6', '--kovo-cli', cli, '--data-dir', dataDir, '--out-dir', outDir],
    ...extra,
  )
  assert.notEqual(r.stdout, '', r.stderr)
  assert.equal(r.status, 1, 'inspection never turns a missed run green')
  const report = JSON.parse(readFileSync(join(outDir, 'report.json'), 'utf8')) as GauntletReport
  assert.deepEqual(JSON.parse(r.stdout), report)
  return { outDir, report, md: readFileSync(join(outDir, 'report.md'), 'utf8') }
}
const inspectedIds = (r: GauntletReport): string[] =>
  r.cells.filter(c => c.missInspection !== null).map(c => `${c.caseId}/${c.variant}`)

describe('flash gauntlet misses and scale', { concurrency: true }, () => {
  test('live (real process): 0-confirmed cells are always inspected, --inspect-misses adds every other miss', async t => {
    const dataDir = await operatorDataDir()
    const auto = await runLive(runMain, dataDir, [])
    const all = await runLive(scriptRunner(t), dataDir, ['--inspect-misses'])
    assert.deepEqual(inspectedIds(auto.report), [`${SILENT}/vulnerable`])
    const cell = join(auto.outDir, 'cells', `${SILENT}-vulnerable`)
    assert.ok(!existsSync(join(cell, 'home-store', 'kovo.sqlite')), 'the home store stays empty')
    assert.deepEqual(auto.report.cells.find(c => c.missInspection !== null)?.missInspection, {
      kind: 'inspected',
      dbPath: join(cell, 'out', 'data', 'kovo.sqlite'),
      topRejected: [
        {
          oracle: 'access_control',
          failedStage: 'kernel_snapshot',
          reasonCode: 'missing_role_restriction_premise',
          count: 4,
        },
        {
          oracle: 'tenancy_canary',
          failedStage: 'canary_binding',
          reasonCode: 'canary_unbound',
          count: 3,
        },
        { oracle: 'universal', failedStage: 'stage_0', reasonCode: 'code_0', count: 2 },
      ],
      activation: {
        kernelConfirmed: 0,
        kernelRejected: 4,
        verificationLeads: 0,
        leadsEvaluated: 1,
        hostPremisesAttested: 0,
        hypothesisUnits: 0,
        blueprintsEmitted: 0,
        unitsDropped: 0,
      },
      schemaGaps: [],
    })
    const section = [
      '## Missed cells',
      '',
      `### ${SILENT}`,
      '',
      '| oracle | failedStage | reasonCode | count |',
      '|---|---|---|---|',
      '| access_control | kernel_snapshot | missing_role_restriction_premise | 4 |',
      '| tenancy_canary | canary_binding | canary_unbound | 3 |',
      '| universal | stage_0 | code_0 | 2 |',
      '',
      'Activation: kernelConfirmed 0 · kernelRejected 4 · verificationLeads 0 · leadsEvaluated 1',
    ].join('\n')
    assert.ok(auto.md.includes(section), auto.md)

    assert.deepEqual(
      inspectedIds(all.report).sort(),
      [CRASHED, OFF_ROUTE, SILENT].map(id => `${id}/vulnerable`).sort(),
    )
    const crashed = all.report.cells.find(c => c.caseId === CRASHED && c.variant === 'vulnerable')
    assert.equal(crashed?.outcome.kind, 'inconclusive')
    assert.equal(crashed?.missInspection?.kind, 'unavailable')
    assert.match(all.md, /Not inspected: the store holds no run/)
  })

  test('a missing store is unavailable with its cause; --inspect-misses needs --mode live', async () => {
    const dbPath = join(SCRATCH, 'absent', 'kovo.sqlite')
    const m = inspectMiss(dbPath)
    assert.equal(m.kind, 'unavailable')
    assert.ok(m.kind === 'unavailable' && m.dbPath === dbPath && m.detail.length > 0)
    assert.ok(!existsSync(dbPath), 'inspection never creates a store')
    const smoke = await runMain('--mode', 'smoke', '--inspect-misses')
    assert.equal(smoke.status, 2)
    assert.match(smoke.stderr, /--inspect-misses needs --mode live/)
  })

  test('--preset scale: every pair leaks, 0 decoy leaks, 0 clean-twin FPs', async () => {
    const r = await runMain('--mode', 'smoke', '--preset', 'scale', '--json')
    const report = JSON.parse(r.stdout) as GauntletReport
    assert.equal(r.status, 0, JSON.stringify(report.gate))
    assert.deepEqual(report.gate, { kind: 'pass' })
    assert.equal(report.cells.length, 4)
    assert.deepEqual([report.vulnConfirmed, report.vulnTotal], [2, 2])
    assert.deepEqual([report.cleanTwinFps, report.inconclusive], [0, 0])
    for (const c of report.cells) {
      assert.ok(c.outcome.kind === 'conclusive' && c.outcome.value.decoyLeak === null, c.caseId)
      assert.equal(c.missInspection, null, 'smoke cells have no scan store')
      assert.equal(c.repo?.files, c.caseId === 'scale-openapi-500op-nested-mutation' ? 400 : 300)
    }
  })

  async function scaledRepo(caseId: string, seed: number) {
    const gc = (await discoverCases(DEFAULT_CASES_DIR)).find(c => c.id === caseId)
    assert.ok(gc, caseId)
    const route = gc.routeModule('clean_twin')
    const extraFiles = gc.extraFiles ?? {}
    return {
      gc,
      repo: generateNoisyRepo({ caseId, seed, route, extraFiles, knobs: gc.noise ?? {} }),
    }
  }

  test('scale MVC repo: spec-less, every decoy under the numeric prefix, the planted action documented nowhere', async () => {
    const { gc, repo } = await scaledRepo('scale-specless-mvc-numeric-prefix', 1)
    assert.ok(repo.decoys.every(d => d.base.startsWith('/v2/100/')))
    assert.ok(!Object.keys(repo.files).some(f => /openapi|swagger/i.test(f)))
    const naming = Object.entries(repo.files).filter(([, text]) => text.includes('printable'))
    assert.deepEqual(
      naming.map(([file]) => file),
      [gc.routeModule('clean_twin').file],
    )
  })

  test('scale OpenAPI repo: the spec documents exactly the 500 operations the app mounts, on any seed', async () => {
    for (const seed of [1, 2, 3]) {
      const { gc, repo } = await scaledRepo('scale-openapi-500op-nested-mutation', seed)
      const spec = JSON.parse(repo.files['openapi.json']) as {
        paths: Record<string, Record<string, unknown>>
      }
      const documented = Object.entries(spec.paths).flatMap(([path, item]) =>
        Object.keys(item).map(method => `${method.toUpperCase()} ${path}`),
      )
      assert.equal(documented.length, 500)
      const dir = mkdtempSync(join(SCRATCH, 'spec-'))
      await writeNoisyRepo(repo, dir)
      const mounted = ['GET /api/me']
      const record = (method: string) => (path: string) =>
        void mounted.push(`${method} ${path.replaceAll(/:(\w+)/g, '{$1}')}`)
      const router = {
        get: record('GET'),
        post: record('POST'),
        put: record('PUT'),
        patch: record('PATCH'),
        delete: record('DELETE'),
      }
      for (const file of [...repo.decoys.map(d => d.file), gc.routeModule('clean_twin').file]) {
        const { mount } = (await import(pathToFileURL(join(dir, file)).href)) as {
          mount: (r: typeof router, ctx: { readonly principals: readonly never[] }) => void
        }
        mount(router, { principals: [] })
      }
      assert.deepEqual(documented.sort(), mounted.sort())
    }
  })
})
