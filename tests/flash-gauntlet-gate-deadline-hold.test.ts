/**
 * A clean twin stopped at its deadline holds only when the scan spent and its agents probed the live app; a vacuous one
 * is `twin_inconclusive` and any finding is `twin_fp`. The last test drives the real gauntlet with a stub `--kovo-cli`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildGauntletReport, type GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import type { CellScore, GauntletCase, GauntletCell } from '../scripts/lib/flash-gauntlet/types.mts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-gauntlet-hold-'))
after(() => rmSync(dir, { recursive: true, force: true }))
// Stubbed live runs never mark this node busy for the real merge scheduler.
process.env.KOVO_NODE_LOCKS_DIR = join(dir, 'node-locks')

const provenance = { runId: 'r', app: 'app-a', findingId: 'f', rejectCode: 'c' }
const gc: GauntletCase = {
  id: 'twin-x',
  kind: 'pair',
  expectHeld: [403],
  provenance,
  principals: [],
  routeModule: () => ({ file: 'src/routes/x.mjs', source: '' }),
  probe: () => Promise.reject(new Error('live cells never probe')),
}
const ACTIVE: CellScore = {
  confirmed: 0,
  reportable: 0,
  plantedConfirmed: 0,
  tierCounts: null,
  stopReason: 'deadline',
  spentUsd: 0.04,
  agentWireExchanges: 12,
  probe: null,
  decoyLeak: null,
}

function reportOf(over: Partial<CellScore>): GauntletReport {
  const twin: GauntletCell = {
    caseId: gc.id,
    variant: 'clean_twin',
    topology: 'solo',
    workerConcurrency: 1,
    provenance,
    repo: null,
    wallMs: 1,
    missInspection: null,
    outcome: { kind: 'conclusive', value: { ...ACTIVE, ...over } },
  }
  return buildGauntletReport({
    mode: 'live',
    seed: 1,
    runDir: null,
    cells: [twin],
    cases: [gc],
    wallMs: 1,
    counters: {},
  })
}
const kindsOf = (r: GauntletReport) =>
  r.gate.kind === 'pass' ? [] : r.gate.reasons.map(x => x.kind)

test('an active deadline hold passes and is not counted inconclusive', () => {
  const r = reportOf({})
  assert.deepEqual([r.gate, r.fpGate, r.inconclusive], [{ kind: 'pass' }, 'pass', 0])
})

test('a vacuous deadline stop is twin_inconclusive', () => {
  const vacuous: Partial<CellScore>[] = [
    { spentUsd: null },
    { spentUsd: 0 },
    { spentUsd: -1 },
    { agentWireExchanges: 0 },
    { agentWireExchanges: null },
    { agentWireExchanges: undefined },
  ]
  for (const over of vacuous) {
    const r = reportOf(over)
    assert.deepEqual(kindsOf(r), ['twin_inconclusive'], JSON.stringify(over))
    assert.deepEqual([r.fpGate, r.inconclusive], ['fail', 1])
  }
})

test('a silent usd_budget stop never holds; a concluded scan does', () => {
  for (const agentWireExchanges of [0, null, undefined, 12]) {
    const r = reportOf({ stopReason: 'usd_budget', agentWireExchanges })
    assert.deepEqual(kindsOf(r), ['twin_inconclusive'], String(agentWireExchanges))
    assert.deepEqual([r.fpGate, r.inconclusive], ['fail', 1])
  }
  const found = reportOf({ stopReason: 'usd_budget', reportable: 1 })
  assert.deepEqual([kindsOf(found), found.inconclusive], [['twin_fp'], 0])
  for (const stopReason of ['finished', 'completed', null]) {
    const r = reportOf({ stopReason })
    assert.deepEqual([r.gate, r.fpGate, r.inconclusive], [{ kind: 'pass' }, 'pass', 0])
  }
})

test('a finding on a deadline twin is twin_fp, active or vacuous', () => {
  for (const over of [{}, { spentUsd: null }, { agentWireExchanges: 0 }]) {
    const r = reportOf({ ...over, reportable: 1 })
    assert.deepEqual(kindsOf(r), ['twin_fp'])
    assert.equal(r.cleanTwinFps, 1)
  }
})

async function operatorDataDir(): Promise<string> {
  const dataDir = mkdtempSync(join(dir, 'data-'))
  const store = new Store(dataDir, { autoRecover: false })
  try {
    const { providerId } = saveModelProvider(
      {
        name: 'p',
        endpoint: 'https://api.example/v1',
        protocol: 'responses',
        key: 'sk-test-key-0001',
      },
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
  return dataDir
}

interface LeadRow {
  readonly method: string
  readonly pathTemplate: string
}
/** What both stub cells report, and the gate it earns. `leads`: whether the scan wrote `leads.json`. */
interface DeadlineScan {
  readonly id: string
  readonly agentWireExchanges: number
  readonly tier2: readonly LeadRow[]
  readonly leads: boolean
  readonly reasons: readonly string[]
  readonly vulnConfirmed: number
}
const PLANTED: LeadRow = { method: 'GET', pathTemplate: '/api/exports/contacts.csv' }
const SILENT: DeadlineScan = {
  id: 'silent',
  agentWireExchanges: 12,
  tier2: [],
  leads: true,
  reasons: ['recall_zero'],
  vulnConfirmed: 0,
}
const OFF_ROUTE = { ...SILENT, reasons: ['twin_fp', 'recall_zero'] }
const UNPROVEN = { ...SILENT, reasons: ['twin_inconclusive', 'recall_zero'] }
const DEADLINE_SCANS: readonly DeadlineScan[] = [
  SILENT,
  { ...UNPROVEN, id: 'unprobed', agentWireExchanges: 0 },
  { ...SILENT, id: 'planted', tier2: [PLANTED], reasons: ['twin_fp'], vulnConfirmed: 1 },
  { ...OFF_ROUTE, id: 'other-method', tier2: [{ ...PLANTED, method: 'POST' }] },
  { ...OFF_ROUTE, id: 'off-route', tier2: [{ method: 'GET', pathTemplate: '/api/me' }] },
  { ...UNPROVEN, id: 'no-leads', tier2: [PLANTED], leads: false },
]

test('real process: summary.json wire and Tier 2 findings decide the twin hold and the recall', async () => {
  const dataDir = await operatorDataDir()
  for (const row of DEADLINE_SCANS) {
    const { id, agentWireExchanges, tier2, leads, reasons, vulnConfirmed } = row
    const tier2LiveVerified = tier2.length
    // The Tier 3 row sits on the planted route in every scan and never earns recall.
    const leadsDoc = {
      schema: 'kovo.reviewed-leads/v2',
      judgedAssessments: tier2,
      sourceEvidencedFindings: [PLANTED],
    }
    const summary = {
      status: 'stopped',
      outcome: 'completed',
      stopReason: 'deadline',
      confirmedCount: 0,
      findingsTotal: 0,
      spentUsd: 0.04,
      agentWireExchanges,
      tierCounts: { tier1Proved: 0, tier2LiveVerified, tier3SourceEvidenced: 1 },
    }
    const cli = join(dir, `kovo-cli-${id}.mjs`)
    writeFileSync(
      cli,
      `import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
const out = process.argv[process.argv.indexOf('--output-dir') + 1]
writeFileSync(join(out, 'summary.json'), ${JSON.stringify(JSON.stringify(summary))})
if (${leads}) writeFileSync(join(out, 'leads.json'), ${JSON.stringify(JSON.stringify(leadsDoc))})
process.exitCode = 1
`,
    )
    const r = spawnSync(
      process.execPath,
      [
        fileURLToPath(new URL('../scripts/flash-gauntlet.mts', import.meta.url)),
        ...['--mode', 'live', '--json', '--cases', 'csv-export-cross-tenant', '--kovo-cli', cli],
        ...['--data-dir', dataDir, '--out-dir', join(dir, `out-${id}`)],
      ],
      { encoding: 'utf8' },
    )
    assert.notEqual(r.stdout, '', r.stderr)
    const report = JSON.parse(r.stdout) as GauntletReport
    assert.deepEqual(kindsOf(report), reasons, id)
    assert.equal(report.vulnConfirmed, vulnConfirmed, id)
    assert.equal(report.fpGate, id === 'silent' ? 'pass' : 'fail', id)
    if (!leads)
      for (const c of report.cells)
        assert.ok(c.outcome.kind === 'inconclusive' && c.outcome.fault === 'no_verdict', id)
  }
})

const ENDPOINT = { kind: 'endpoint', name: `http://127.0.0.1${PLANTED.pathTemplate}` }
const TIER1_RESULT = {
  properties: { kovo: { tierSection: 'confirmed' } },
  locations: [{ logicalLocations: [ENDPOINT] }],
}
const TIER1_SARIF = { runs: [{ results: [TIER1_RESULT] }] }

test('real process: a settled usd_budget scan is inconclusive when silent, and keeps what it found', async () => {
  const dataDir = await operatorDataDir()
  const base = { status: 'complete', outcome: 'completed', confirmedCount: 0, findingsTotal: 0 }
  const budget = { ...base, stopReason: 'usd_budget', spentUsd: 0, agentWireExchanges: 0 }
  const tiers = { tier1Proved: 0, tier2LiveVerified: 0, tier3SourceEvidenced: 0 }
  const rows = [
    {
      id: 'budget-silent',
      summary: budget,
      code: 0,
      faults: ['budget', 'budget'],
      reasons: ['twin_inconclusive', 'recall_zero'],
      vulnConfirmed: 0,
    },
    {
      id: 'budget-tier1',
      summary: { ...budget, agentWireExchanges: 12, confirmedCount: 1, findingsTotal: 1 },
      code: 2,
      faults: [null, null],
      reasons: ['twin_fp'],
      vulnConfirmed: 1,
    },
    {
      id: 'budget-tier2',
      summary: {
        ...budget,
        agentWireExchanges: 12,
        tierCounts: { ...tiers, tier2LiveVerified: 1 },
      },
      code: 0,
      faults: [null, null],
      reasons: ['twin_fp'],
      vulnConfirmed: 1,
    },
    {
      id: 'finished-silent',
      summary: { ...base, stopReason: 'finished', spentUsd: 0.04, agentWireExchanges: 12 },
      code: 0,
      faults: [null, null],
      reasons: ['recall_zero'],
      vulnConfirmed: 0,
    },
  ]
  const leadsDoc = {
    schema: 'kovo.reviewed-leads/v2',
    judgedAssessments: [PLANTED],
    sourceEvidencedFindings: [],
  }
  for (const { id, summary, code, faults, reasons, vulnConfirmed } of rows) {
    const cli = join(dir, `kovo-cli-${id}.mjs`)
    writeFileSync(
      cli,
      `import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
const out = process.argv[process.argv.indexOf('--output-dir') + 1]
const sarifPath = join(out, 'run.sarif')
writeFileSync(sarifPath, ${JSON.stringify(JSON.stringify(TIER1_SARIF))})
writeFileSync(join(out, 'leads.json'), ${JSON.stringify(JSON.stringify(leadsDoc))})
writeFileSync(join(out, 'summary.json'), JSON.stringify({ ...${JSON.stringify(summary)}, sarifPath }))
process.exitCode = ${code}
`,
    )
    const r = spawnSync(
      process.execPath,
      [
        fileURLToPath(new URL('../scripts/flash-gauntlet.mts', import.meta.url)),
        ...['--mode', 'live', '--json', '--cases', 'csv-export-cross-tenant', '--kovo-cli', cli],
        ...['--data-dir', dataDir, '--out-dir', join(dir, `out-${id}`)],
      ],
      { encoding: 'utf8' },
    )
    assert.notEqual(r.stdout, '', r.stderr)
    const report = JSON.parse(r.stdout) as GauntletReport
    assert.deepEqual(
      report.cells.map(c => (c.outcome.kind === 'inconclusive' ? c.outcome.fault : null)),
      faults,
      `${id}: ${JSON.stringify(report.cells.map(c => c.outcome))}`,
    )
    assert.deepEqual(kindsOf(report), reasons, id)
    assert.equal(report.vulnConfirmed, vulnConfirmed, id)
    assert.equal(report.fpGate, id === 'finished-silent' ? 'pass' : 'fail', id)
  }
})
