/**
 * The strict 0-FP gate counts Tier 2 Live Verified findings on a clean twin like Tier 1 reportable ones, and the
 * recall half credits both tiers on a planted route. Tier 3 Source-Evidenced stays advisory in both.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildGauntletReport, type GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import type {
  CellScore,
  CellTierCounts,
  GauntletCase,
  GauntletCell,
} from '../scripts/lib/flash-gauntlet/types.mts'

const provenance = { runId: 'r', app: 'app-a', findingId: 'f', rejectCode: 'c' }
const pair: GauntletCase = {
  id: 'twin-x',
  kind: 'pair',
  expectHeld: [403],
  provenance,
  principals: [],
  routeModule: () => ({ file: 'src/routes/x.mjs', source: '' }),
  probe: () => Promise.reject(new Error('live cells never probe')),
}

const tiers = (t1: number, t2: number, t3: number): CellTierCounts => ({
  tier1Proved: t1,
  tier2LiveVerified: t2,
  tier3SourceEvidenced: t3,
})

function reportOf(
  over: Partial<CellScore>,
  variant: GauntletCell['variant'] = 'clean_twin',
  gc: GauntletCase = pair,
): GauntletReport {
  const value: CellScore = {
    confirmed: 0,
    reportable: 0,
    plantedConfirmed: 0,
    tierCounts: null,
    stopReason: 'finished',
    spentUsd: 0.04,
    agentWireExchanges: 12,
    probe: null,
    decoyLeak: null,
    ...over,
  }
  const cell: GauntletCell = {
    caseId: gc.id,
    variant,
    topology: 'solo',
    workerConcurrency: 1,
    provenance,
    repo: null,
    wallMs: 1,
    missInspection: null,
    outcome: { kind: 'conclusive', value },
  }
  const run = { mode: 'live', seed: 1, runDir: null, wallMs: 1, counters: {} } as const
  return buildGauntletReport({ ...run, cells: [cell], cases: [gc] })
}

function assertTwinFp(r: GauntletReport, reportable: number): void {
  assert.deepEqual(r.gate, {
    kind: 'fail',
    reasons: [{ kind: 'twin_fp', caseId: pair.id, reportable }],
  })
  assert.deepEqual([r.cleanTwinFps, r.fpGate, r.inconclusive], [reportable, 'fail', 0])
}

test('a Tier 2 Live Verified finding on a clean twin is twin_fp', () => {
  assertTwinFp(reportOf({ tierCounts: tiers(0, 1, 0) }), 1)
})

test('a Tier 3 Source-Evidenced finding on a clean twin stays advisory', () => {
  const r = reportOf({ tierCounts: tiers(0, 0, 1) })
  assert.deepEqual([r.gate, r.cleanTwinFps, r.fpGate], [{ kind: 'pass' }, 0, 'pass'])
})

test('a Tier 1 finding on a clean twin is twin_fp, and Tier 2 adds to it', () => {
  assertTwinFp(reportOf({ confirmed: 1, reportable: 1, tierCounts: tiers(1, 0, 0) }), 1)
  assertTwinFp(reportOf({ confirmed: 1, reportable: 1, tierCounts: tiers(1, 2, 0) }), 3)
})

test('a deadline stop with a Tier 2 finding is twin_fp, active or vacuous', () => {
  for (const over of [{}, { spentUsd: null }, { agentWireExchanges: 0 }])
    assertTwinFp(reportOf({ ...over, stopReason: 'deadline', tierCounts: tiers(0, 1, 0) }), 1)
})

test('Tier 2 gates both variants of a negative control, never the vulnerable cell of a pair', () => {
  const control: GauntletCase = { ...pair, kind: 'negative_control' }
  for (const variant of ['vulnerable', 'clean_twin'] as const)
    assertTwinFp(reportOf({ tierCounts: tiers(0, 1, 0) }, variant, control), 1)
  const vuln = reportOf(
    { confirmed: 1, reportable: 1, plantedConfirmed: 1, tierCounts: tiers(1, 1, 0) },
    'vulnerable',
  )
  assert.deepEqual([vuln.gate, vuln.cleanTwinFps, vuln.fpGate], [{ kind: 'pass' }, 0, 'pass'])
})

test('Tier 1 and Tier 2 findings on a planted route earn recall; off-route Tier 2 and Tier 3 never do', () => {
  const recalled: Partial<CellScore>[] = [
    { plantedConfirmed: 0, plantedTier2: 1, tierCounts: tiers(0, 1, 0) },
    {
      confirmed: 1,
      reportable: 1,
      plantedConfirmed: 1,
      plantedTier2: 0,
      tierCounts: tiers(1, 0, 0),
    },
  ]
  for (const over of recalled) {
    const r = reportOf(over, 'vulnerable')
    assert.deepEqual([r.gate, r.vulnConfirmed], [{ kind: 'pass' }, 1], JSON.stringify(over))
  }
  const missed: Partial<CellScore>[] = [
    { plantedTier2: 0, tierCounts: tiers(0, 1, 0) }, // Tier 2 on a decoy
    { plantedTier2: 0, tierCounts: tiers(0, 0, 1) }, // Tier 3 on a planted route
    { tierCounts: tiers(0, 1, 0) }, // a report older than `plantedTier2`
  ]
  for (const over of missed) {
    const r = reportOf(over, 'vulnerable')
    const gate = { kind: 'fail', reasons: [{ kind: 'recall_zero', vulnTotal: 1 }] }
    assert.deepEqual([r.gate, r.vulnConfirmed], [gate, 0], JSON.stringify(over))
  }
})
