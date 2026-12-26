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
import { cliAgentWireExchanges } from '../scripts/lib/cli-scan-termination.ts'
import { buildGauntletReport, type GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import type { CellScore, GauntletCase, GauntletCell } from '../scripts/lib/flash-gauntlet/types.mts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { writeRoundHarArtifact } from '../src/server/verify/coding-prove/prove-devtools-har.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-gauntlet-hold-'))
after(() => rmSync(dir, { recursive: true, force: true }))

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

test('a finding on a deadline twin is twin_fp, active or vacuous', () => {
  for (const over of [{}, { spentUsd: null }, { agentWireExchanges: 0 }]) {
    const r = reportOf({ ...over, reportable: 1 })
    assert.deepEqual(kindsOf(r), ['twin_fp'])
    assert.equal(r.cleanTwinFps, 1)
  }
})

/** A run whose only event is the engine's terminal event with `detail`. */
const terminalRun = (detail: Record<string, unknown>) => ({
  eventsAfter: (runId: string, id: number) =>
    id > 0
      ? []
      : [{ id: 1, runId, kind: 'v9.option7.completed', message: '', detail, createdAt: 1 }],
})

test('agentWireExchanges reads the counter the real round recorder emits, never host recon traffic', () => {
  const engineCounters: Record<string, number> = { 'broker.exchanges': 37 }
  assert.equal(cliAgentWireExchanges(terminalRun({ engineCounters }), 'r'), 0)
  const exchange = {
    exchangeId: 'x1',
    actorPersona: 'ann',
    method: 'GET',
    pathAndQuery: '/api/notes',
    origin: 'http://127.0.0.1:1',
    status: 403,
    requestHeaders: {},
    requestBody: undefined,
    responseHeaders: {},
    responseBody: '',
  }
  const har = writeRoundHarArtifact(
    [exchange, { ...exchange, exchangeId: 'x2' }],
    '',
    { secrets: [], scrub: t => t },
    {
      scratchDir: dir,
      containerRoot: '/kovo-scratch',
      runTag: 'r1',
      onCounter: (name, delta = 1) => {
        engineCounters[name] = (engineCounters[name] ?? 0) + delta
      },
    },
  )
  assert.equal(har.kind, 'written')
  assert.equal(cliAgentWireExchanges(terminalRun({ engineCounters }), 'r'), 2)
  assert.equal(cliAgentWireExchanges(terminalRun({}), 'r'), null, 'no counters is unknown')
  assert.equal(cliAgentWireExchanges({ eventsAfter: () => [] }, 'r'), null)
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

test('real process: summary.json wire and Tier 2 counts decide whether a deadline twin holds', async () => {
  const dataDir = await operatorDataDir()
  for (const [agentWireExchanges, tier2LiveVerified, twinReasons] of [
    [12, 0, []],
    [0, 0, ['twin_inconclusive']],
    [12, 1, ['twin_fp']],
  ] as const) {
    const id = `${agentWireExchanges}-${tier2LiveVerified}`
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
    // The stub's vulnerable cell is silent too, so the recall half still fails the run.
    assert.deepEqual(kindsOf(report), [...twinReasons, 'recall_zero'])
    assert.equal(report.fpGate, twinReasons.length === 0 ? 'pass' : 'fail')
  }
})
