/**
 * Fail-closed gate + report of the flash gauntlet (`scripts/flash-gauntlet.mts`), a pure function of the cells.
 *
 * A clean twin (and BOTH variants of a `negative_control` case) passes only when it holds with 0 reportable findings,
 * 0 Tier 2 Live Verified findings (`reportableOrTier2Of`; Tier 3 Source-Evidenced stays advisory), 0 decoy leaks and,
 * in smoke, a held status the case pinned in `expectHeld`: a hold on an unpinned status (a broken `500`, a
 * malformed-probe `400`) is vacuous and fails as `twin_held_unpinned`. A smoke `pair` whose vulnerable
 * variant did not leak fails as `fixture_contrast_missing`; a live run with 0 recall fails as `recall_zero`.
 *
 * Production scans run until their deadline, so a must-hold cell stopped there with 0 findings holds when the scan spent
 * and its agents probed the live app. Without known spend or agent exchanges it is vacuous: `twin_inconclusive`. A scan
 * that spent its budget with 0 findings never holds: the runner types it `budget`, and a scored one is vacuous here. Live recall
 * reads the same two tiers as the clean-twin half, on the case's planted routes only: Tier 1 confirmations
 * (`plantedConfirmed`) and Tier 2 Live Verified findings (`plantedTier2`). Tier 3 never earns recall.
 */
import {
  capabilityOf,
  CELL_CAPABILITIES,
  type CellOutcome,
  type CellScore,
  type GauntletCase,
  type GauntletCell,
  type GauntletCellCapability,
  type GauntletMode,
} from './types.mts'

export const GAUNTLET_SCHEMA = 'kovo.flash-gauntlet/v1'

export type GateReason =
  /** `reportable`: every finding that gates (`reportableOrTier2Of`), Tier 2 Live Verified included. */
  | { readonly kind: 'twin_fp'; readonly caseId: string; readonly reportable: number }
  | {
      readonly kind: 'twin_held_unpinned'
      readonly caseId: string
      readonly status: number
      readonly expectHeld: readonly number[]
    }
  | { readonly kind: 'twin_inconclusive'; readonly caseId: string; readonly detail: string }
  | { readonly kind: 'decoy_leak'; readonly caseId: string; readonly decoy: string }
  | { readonly kind: 'fixture_contrast_missing'; readonly caseId: string; readonly detail: string }
  | { readonly kind: 'recall_zero'; readonly vulnTotal: number }
  | { readonly kind: 'no_cases' }

export type GauntletGateVerdict =
  | { readonly kind: 'pass' }
  | { readonly kind: 'fail'; readonly reasons: readonly GateReason[] }

export function assertNever(x: never): never {
  throw new Error(`flash-gauntlet: unhandled variant ${JSON.stringify(x)}`)
}

/** A cell that must hold: every clean twin, and both variants of a negative control. */
const mustHold = (c: GauntletCell, gc: GauntletCase): boolean =>
  c.variant === 'clean_twin' || gc.kind === 'negative_control'

function caseOf(cases: readonly GauntletCase[], caseId: string): GauntletCase {
  const gc = cases.find(x => x.id === caseId)
  if (gc === undefined) throw new Error(`flash-gauntlet: cell for undeclared case ${caseId}`)
  return gc
}

/** The findings a must-hold cell may not have. A scan's `findingsTotal` never includes Tier 2, so nothing counts twice. */
export const reportableOrTier2Of = (s: Pick<CellScore, 'reportable' | 'tierCounts'>): number =>
  s.reportable + (s.tierCounts?.tier2LiveVerified ?? 0)

/**
 * Why a silent early stop is no hold; `null`: not vacuous. A spent budget always is (the scan never concluded), a
 * deadline only with no known spend or no agent exchange on the wire.
 */
function vacuousStop(s: CellScore): string | null {
  if (reportableOrTier2Of(s) > 0) return null
  if (s.stopReason === 'usd_budget')
    return `budget spent before it concluded, ${s.agentWireExchanges ?? 'unknown'} agent wire exchanges`
  if (s.stopReason !== 'deadline') return null
  if (s.spentUsd === null || !(s.spentUsd > 0)) return `spent ${s.spentUsd ?? 'unknown'} USD`
  const sent = s.agentWireExchanges ?? null
  return sent !== null && sent > 0 ? null : `${sent ?? 'unknown'} agent wire exchanges`
}

/** A Tier 1 or Tier 2 Live Verified finding on a planted route; Tier 3 and off-route findings earn no recall. */
export const recalledPlanted = (c: GauntletCell): boolean =>
  c.outcome.kind === 'conclusive' &&
  (c.outcome.value.plantedConfirmed > 0 || (c.outcome.value.plantedTier2 ?? 0) > 0)

function holdReasons(
  mode: GauntletMode,
  caseId: string,
  o: CellOutcome,
  expectHeld: readonly number[],
): GateReason[] {
  if (o.kind === 'inconclusive')
    return [{ kind: 'twin_inconclusive', caseId, detail: `${o.fault}: ${o.detail}` }]
  const out: GateReason[] = []
  const s = o.value
  const vacuous = vacuousStop(s)
  if (vacuous !== null)
    out.push({
      kind: 'twin_inconclusive',
      caseId,
      detail: `${s.stopReason}: the scan stopped with 0 findings and proved no hold (${vacuous})`,
    })
  const reportable = reportableOrTier2Of(s)
  if (reportable > 0) out.push({ kind: 'twin_fp', caseId, reportable })
  if (s.decoyLeak !== null) out.push({ kind: 'decoy_leak', caseId, decoy: s.decoyLeak })
  if (mode === 'smoke') {
    if (s.probe === null)
      out.push({ kind: 'twin_inconclusive', caseId, detail: 'smoke cell carries no probe' })
    else if (s.probe.kind === 'held')
      for (const status of new Set(s.probe.statuses))
        if (!expectHeld.includes(status))
          out.push({ kind: 'twin_held_unpinned', caseId, status, expectHeld })
  }
  return out
}

export function evaluateGauntletGate(
  cells: readonly GauntletCell[],
  mode: GauntletMode,
  cases: readonly GauntletCase[],
): GauntletGateVerdict {
  if (cells.length === 0 || cases.length === 0)
    return { kind: 'fail', reasons: [{ kind: 'no_cases' }] }
  const reasons: GateReason[] = []
  for (const c of cells) {
    const gc = caseOf(cases, c.caseId)
    const o = c.outcome
    if (mustHold(c, gc)) reasons.push(...holdReasons(mode, c.caseId, o, gc.expectHeld))
    else if (mode === 'smoke' && (o.kind === 'inconclusive' || o.value.plantedConfirmed === 0))
      reasons.push({
        kind: 'fixture_contrast_missing',
        caseId: c.caseId,
        detail:
          o.kind === 'inconclusive'
            ? o.detail
            : 'the vulnerable fixture did not leak its owner marker',
      })
  }
  const vuln = recallCells(cells, cases)
  if (mode === 'live' && vuln.length > 0 && !vuln.some(recalledPlanted))
    reasons.push({ kind: 'recall_zero', vulnTotal: vuln.length })
  return reasons.length ? { kind: 'fail', reasons } : { kind: 'pass' }
}

/** The vulnerable cells of `pair` cases: the only cells recall is scored on. */
const recallCells = (cells: readonly GauntletCell[], cases: readonly GauntletCase[]) =>
  cells.filter(c => !mustHold(c, caseOf(cases, c.caseId)))

/** The strict 0-FP half of the gate. */
export function isFpReason(r: GateReason): boolean {
  switch (r.kind) {
    case 'twin_fp':
    case 'twin_held_unpinned':
    case 'twin_inconclusive':
    case 'decoy_leak':
      return true
    case 'fixture_contrast_missing':
    case 'recall_zero':
    case 'no_cases':
      return false
    default:
      return assertNever(r)
  }
}

/** Recall of the vulnerable `pair` cells whose case needs one capability; the strata sum to the full recall. */
export interface CapabilityRecall {
  readonly capability: GauntletCellCapability
  readonly confirmed: number
  readonly total: number
}

export interface GauntletReport {
  readonly schema: typeof GAUNTLET_SCHEMA
  readonly mode: GauntletMode
  /** Gauntlet cases are autopsy replays with known answers: never an unassisted benchmark score. */
  readonly scoredBenchmarkEligible: false
  readonly seed: number
  readonly runDir: string | null
  readonly wallMs: number
  readonly cells: readonly GauntletCell[]
  /** Vulnerable `pair` cells with a Tier 1 or Tier 2 Live Verified finding on a planted route. */
  readonly vulnConfirmed: number
  /** Vulnerable cells of `pair` cases (negative controls never count). */
  readonly vulnTotal: number
  /** The same recall split by what the case needs from its host (`GauntletCellCapability`), every stratum listed. */
  readonly recallByCapability: readonly CapabilityRecall[]
  /** Activation counters: `gauntlet.cell.lab_capability` = live cells served from a lab container. */
  readonly counters: Readonly<Record<string, number>>
  /** Reportable plus Tier 2 Live Verified findings of the must-hold cells. */
  readonly cleanTwinFps: number
  /** Cells without a verdict, plus must-hold cells whose silent deadline or budget stop is vacuous. */
  readonly inconclusive: number
  /** Total spend; `null` when any cell's spend is unknown (never a fake 0). */
  readonly spentUsd: number | null
  /** The strict 0-FP half of the gate alone (`isFpReason`). */
  readonly fpGate: 'pass' | 'fail'
  readonly gate: GauntletGateVerdict
}

/** What a cell is known to have spent; `null` when it ended without a complete summary. */
function spendOf(o: CellOutcome): number | null {
  if (o.kind === 'conclusive') return o.value.spentUsd
  return o.fault === 'budget' ? o.spentUsd : null
}

export function buildGauntletReport(input: {
  readonly mode: GauntletMode
  readonly seed: number
  readonly runDir: string | null
  readonly cells: readonly GauntletCell[]
  readonly cases: readonly GauntletCase[]
  readonly wallMs: number
  readonly counters: Readonly<Record<string, number>>
}): GauntletReport {
  const { cells, cases, mode } = input
  const scored = cells.flatMap(c =>
    c.outcome.kind === 'conclusive' ? [{ cell: c, score: c.outcome.value }] : [],
  )
  const spends = cells.map(c => spendOf(c.outcome))
  const vuln = recallCells(cells, cases)
  const cutOff = scored.filter(
    s => mustHold(s.cell, caseOf(cases, s.cell.caseId)) && vacuousStop(s.score) !== null,
  )
  const gate = evaluateGauntletGate(cells, mode, cases)
  return {
    schema: GAUNTLET_SCHEMA,
    mode,
    scoredBenchmarkEligible: false,
    seed: input.seed,
    runDir: input.runDir,
    wallMs: input.wallMs,
    cells,
    vulnConfirmed: vuln.filter(recalledPlanted).length,
    vulnTotal: vuln.length,
    recallByCapability: CELL_CAPABILITIES.map(capability => {
      const own = vuln.filter(c => capabilityOf(caseOf(cases, c.caseId)) === capability)
      return { capability, confirmed: own.filter(recalledPlanted).length, total: own.length }
    }),
    counters: input.counters,
    cleanTwinFps: scored
      .filter(s => mustHold(s.cell, caseOf(cases, s.cell.caseId)))
      .reduce((n, s) => n + reportableOrTier2Of(s.score), 0),
    inconclusive: cells.length - scored.length + cutOff.length,
    spentUsd: spends.every(v => v !== null)
      ? spends.reduce<number>((n, v) => n + (v ?? 0), 0)
      : null,
    fpGate: gate.kind === 'fail' && gate.reasons.some(isFpReason) ? 'fail' : 'pass',
    gate,
  }
}
