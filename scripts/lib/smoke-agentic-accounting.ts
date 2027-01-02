// Structured scorecard artifact readers and lift-cell accounting for the smoke battery.

import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

import type { BenchMode } from '../../benchmarks/realistic-bench/lib/types.ts'
import { cellSlug, realisticArtifactPaths } from './realistic-cell-artifacts.ts'
import type { CellMetrics } from './smoke-agentic-gates.ts'

/** The mode every lift/rotation cell runs in; its artifacts and its floor baseline carry the same mode. */
export const SMOKE_CELL_MODE: BenchMode = 'white-box'

// ---------------------------------------------------------------------------
// Artifact readers (structured only; never dump raw bodies)
// ---------------------------------------------------------------------------

export interface ScorecardLike {
  app?: string
  seed?: number
  targets?: number
  confirmed?: number
  precision?: number
  decoyFalsePositives?: number
  unmatchedFalsePositives?: number
  totalCostUsd?: number
  funnel?: { specSubmitted?: number; zeroLlmConfirmed?: number }
  vulns?: Array<{ siteId: string; outcome: string; matchedFindingIds?: string[] }>
}

export interface MetaLike {
  durationMs?: number
  notes?: string[]
  assignments?: { completed?: number }
}

export function readJson<T>(path: string): T | null {
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as T
  } catch {
    return null
  }
}

export function confirmedSiteIds(card: ScorecardLike | null): string[] {
  return (card?.vulns ?? []).filter(vuln => vuln.outcome === 'confirmed').map(vuln => vuln.siteId)
}

export function preservedSiteIds(card: ScorecardLike | null, baselineIds: string[]): number {
  const confirmed = new Set(
    (card?.vulns ?? []).filter(vuln => vuln.outcome === 'confirmed').map(vuln => vuln.siteId),
  )
  return baselineIds.filter(id => confirmed.has(id)).length
}

export interface CellAccountingInput {
  kind: CellMetrics['kind']
  card: ScorecardLike | null
  baseline: ScorecardLike | null
}

export interface CellAccounting {
  confirmed: number
  floorConfirmed: number | null
  floorPreserved: number | null
  netNew: number | null
  conversion: number | null
}

/** Pure accounting for lift/rotation cells: confirmed sites against the pinned floor baseline. */
export function computeCellAccounting(input: CellAccountingInput): CellAccounting {
  const { kind, card, baseline } = input
  const confirmed = card?.confirmed ?? 0
  const baselineIds = confirmedSiteIds(baseline)
  const floorConfirmed = baseline?.confirmed ?? null
  const floorPreserved =
    kind === 'lift' && baselineIds.length > 0 ? preservedSiteIds(card, baselineIds) : null
  const netNew =
    kind === 'lift'
      ? card && floorConfirmed !== null
        ? confirmed - floorConfirmed
        : null
      : card
        ? confirmed
        : null
  const conversion = (card?.targets ?? 0) > 0 ? confirmed / card!.targets! : conversionOf(card)
  return { confirmed, floorConfirmed, floorPreserved, netNew, conversion }
}

export interface ResolvedLiftBaseline {
  card: ScorecardLike
  conversion: number | null
  source: 'floor-scorecard' | 'snapshot-baseline' | 'default-baseline'
  path: string
}

/**
 * Resolve the floor baseline scorecard / conversion for the lift cell without weakening any gate:
 * 1. explicit `--floor-scorecard`
 * 2. `<snapshotRoot>/baseline/<app>-seed<seed>-white-box.json`
 * 3. `<defaultSnapshotRoot>/baseline/<app>-seed<seed>-white-box.json` (when `--out-dir` moved snapshotRoot)
 */
export function resolveLiftBaseline(input: {
  floorScorecard?: string
  snapshotRoot: string
  defaultSnapshotRoot?: string
  app: string
  seed: number
}): ResolvedLiftBaseline | null {
  const slug = cellSlug(input.app, input.seed, SMOKE_CELL_MODE)
  if (input.floorScorecard) {
    const card = readJson<ScorecardLike>(input.floorScorecard)
    if (card)
      return {
        card,
        conversion: conversionOf(card),
        source: 'floor-scorecard',
        path: input.floorScorecard,
      }
  }
  const localPath = realisticArtifactPaths(join(input.snapshotRoot, 'baseline'), slug).jsonPath
  const localCard = readJson<ScorecardLike>(localPath)
  if (localCard)
    return {
      card: localCard,
      conversion: conversionOf(localCard),
      source: 'snapshot-baseline',
      path: localPath,
    }

  if (
    input.defaultSnapshotRoot &&
    resolve(input.defaultSnapshotRoot) !== resolve(input.snapshotRoot)
  ) {
    const defaultPath = realisticArtifactPaths(
      join(input.defaultSnapshotRoot, 'baseline'),
      slug,
    ).jsonPath
    const defaultCard = readJson<ScorecardLike>(defaultPath)
    if (defaultCard)
      return {
        card: defaultCard,
        conversion: conversionOf(defaultCard),
        source: 'default-baseline',
        path: defaultPath,
      }
  }

  return null
}

export function conversionOf(card: ScorecardLike | null): number | null {
  if (!card) return null
  // Prefer overall target conversion (confirmed/targets); fall back to spec conversion when a
  // caller only has funnel counters. The lift gate compares this with the floor baseline.
  if ((card.targets ?? 0) > 0) return (card.confirmed ?? 0) / card.targets!
  if (!card.funnel) return null
  const submitted = card.funnel.specSubmitted ?? 0
  const confirmed = card.funnel.zeroLlmConfirmed ?? 0
  return submitted > 0 ? confirmed / submitted : confirmed > 0 ? 1 : 0
}

export function countCrashes(text: string): number {
  const patterns = [
    /\brpc\b[^\n]{0,40}\b(?:fail(?:ed|ure)?|error|crash(?:ed|es)?|timeout)\b/gi,
    /\bsandbox\b[^\n]{0,40}\b(?:fail(?:ed|ure)?|error|crash(?:ed|es)?|died)\b/gi,
    /\bworker backend\b[^\n]{0,40}\b(?:fail(?:ed|ure)?|error|unavailable)\b/gi,
  ]
  let count = 0
  for (const pattern of patterns) count += (text.match(pattern) ?? []).length
  return count
}

export function readLog(path: string): string {
  try {
    return readFileSync(path, 'utf8')
  } catch {
    return ''
  }
}
