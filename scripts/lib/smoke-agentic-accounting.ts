// Structured scorecard/snapshot artifact readers and lift-cell accounting for the smoke battery.

import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

import type { CellMetrics } from './smoke-agentic-gates.ts'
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
  resumedFrom?: string | null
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
  source: CellMetrics['source']
  card: ScorecardLike | null
  baseline: ScorecardLike | null
  liftBaseline: number | null
  /** Finding IDs already `runtime_confirmed` inside the resumed snapshot's `kovo.sqlite`. */
  snapshotFindingIds?: ReadonlySet<string>
  /** Finding IDs currently `runtime_confirmed` inside the resumed run's `kovo.sqlite`. */
  resumedFindingIds?: ReadonlySet<string>
}

export interface CellAccounting {
  confirmed: number
  floorConfirmed: number | null
  floorPreserved: number | null
  netNew: number | null
  effectiveConfirmed: number
  conversion: number | null
}

/**
 * Pure accounting for lift/rotation cells (both cold and `--resume-snapshot`).
 *
 * On `--resume-snapshot`, the target app's oracle starts empty so preserved floor findings in
 * `kovo.sqlite` match their planted `card.vulns` sites with `outcome: 'claimed_without_impact'`
 * and `matchedFindingIds` populated, while only post-resume findings earn `outcome: 'confirmed'`.
 * Preserved floor sites are identified strictly by:
 *   1. explicit baseline scorecard `vulns` (`baselineIds`), OR
 *   2. exact finding IDs that were already `runtime_confirmed` in `<snapshot>/kovo.sqlite`
 *      and still match a planted vuln site in `card.vulns` (or still exist in `resumedFindingIds`
 *      when `card.vulns` is omitted).
 *
 * Effective confirmed sites take the union `preservedSites ∪ confirmedSites` (zero double-counting;
 * lost floor findings genuinely drop conversion and fail the `conversion drop <= 10pp` gate).
 */
export function computeCellAccounting(input: CellAccountingInput): CellAccounting {
  const { kind, source, card, baseline } = input
  const confirmed = card?.confirmed ?? 0
  const baselineIds = confirmedSiteIds(baseline)
  const snapIds = input.snapshotFindingIds ?? new Set<string>()
  const resumedIds = input.resumedFindingIds
  const floorConfirmed =
    baseline?.confirmed ?? (source === 'snapshot' && snapIds.size > 0 ? snapIds.size : null)

  if (source !== 'snapshot') {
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
    return {
      confirmed,
      floorConfirmed,
      floorPreserved,
      netNew,
      effectiveConfirmed: confirmed,
      conversion,
    }
  }

  const vulns = card?.vulns ?? []
  const confirmedSites = new Set(confirmedSiteIds(card))
  let preservedSites: Set<string> | null = null

  if (baselineIds.length > 0) {
    const matched = new Set(
      vulns
        .filter(
          vuln =>
            vuln.outcome === 'confirmed' ||
            (snapIds.size > 0 &&
              (vuln.matchedFindingIds ?? []).some(
                id => snapIds.has(id) && (!resumedIds || resumedIds.has(id)),
              )),
        )
        .map(vuln => vuln.siteId),
    )
    preservedSites = new Set(baselineIds.filter(id => matched.has(id)))
  } else if (snapIds.size > 0 && vulns.length > 0) {
    preservedSites = new Set(
      vulns
        .filter(vuln =>
          (vuln.matchedFindingIds ?? []).some(
            id => snapIds.has(id) && (!resumedIds || resumedIds.has(id)),
          ),
        )
        .map(vuln => vuln.siteId),
    )
  }

  let floorPreserved: number | null = null
  let effectiveConfirmed: number
  let netNew: number | null

  if (preservedSites !== null) {
    floorPreserved = preservedSites.size
    const effectiveSites = new Set<string>([...preservedSites, ...confirmedSites])
    effectiveConfirmed = effectiveSites.size
    const freshConfirmed = [...confirmedSites].filter(siteId => !preservedSites.has(siteId)).length
    netNew = kind === 'lift' || card ? freshConfirmed : null
  } else if (snapIds.size > 0 && resumedIds) {
    // No `card.vulns` to map the scorecard count to findings: credit the finding-id union (surviving snapshot ids ∪
    // resumed persisted ids), never `confirmed + surviving` (a re-proven surviving finding would count twice).
    const surviving = [...snapIds].filter(id => resumedIds.has(id))
    floorPreserved = surviving.length
    const cap = (card?.targets ?? 0) > 0 ? card!.targets! : Number.POSITIVE_INFINITY
    const unionIds = new Set<string>([...surviving, ...resumedIds])
    effectiveConfirmed = Math.min(cap, unionIds.size)
    netNew = card ? [...unionIds].filter(id => !snapIds.has(id)).length : null
  } else {
    floorPreserved = null
    effectiveConfirmed = confirmed
    netNew = kind === 'lift' || card ? confirmed : null
  }

  const conversion =
    (card?.targets ?? 0) > 0 ? effectiveConfirmed / card!.targets! : conversionOf(card)
  return { confirmed, floorConfirmed, floorPreserved, netNew, effectiveConfirmed, conversion }
}

export interface ResolvedLiftBaseline {
  card: ScorecardLike
  conversion: number | null
  source: 'floor-scorecard' | 'snapshot-baseline' | 'default-baseline' | 'snapshot-counts'
  path: string
}

/**
 * Resolve the floor baseline scorecard / conversion for the lift cell without weakening any gate:
 * 1. explicit `--floor-scorecard`
 * 2. `<snapshotRoot>/baseline/<app>-seed<seed>-grey-box.json`
 * 3. `<defaultSnapshotRoot>/baseline/<app>-seed<seed>-grey-box.json` (when `--out-dir` moved snapshotRoot)
 * 4. post-floor `snapshot.json` captured in the same run (`counts.runtimeConfirmed / liftTargets`)
 */
export function resolveLiftBaseline(input: {
  floorScorecard?: string
  snapshotRoot: string
  defaultSnapshotRoot?: string
  snapshotDir?: string
  app: string
  seed: number
  liftTargets?: number
}): ResolvedLiftBaseline | null {
  const filename = `${input.app}-seed${input.seed}-grey-box.json`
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
  const localPath = join(input.snapshotRoot, 'baseline', filename)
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
    const defaultPath = join(input.defaultSnapshotRoot, 'baseline', filename)
    const defaultCard = readJson<ScorecardLike>(defaultPath)
    if (defaultCard)
      return {
        card: defaultCard,
        conversion: conversionOf(defaultCard),
        source: 'default-baseline',
        path: defaultPath,
      }
  }

  if (input.snapshotDir && (input.liftTargets ?? 0) > 0) {
    const snapDir =
      bestSnapshotDir(input.snapshotDir) ??
      (hasSnapshot(input.snapshotDir) ? input.snapshotDir : null)
    if (snapDir) {
      const snapPath = join(snapDir, 'snapshot.json')
      const snap = readJson<{ counts?: { runtimeConfirmed?: number } }>(snapPath)
      const confirmed = snap?.counts?.runtimeConfirmed
      if (typeof confirmed === 'number' && Number.isFinite(confirmed) && confirmed >= 0) {
        const card: ScorecardLike = {
          app: input.app,
          seed: input.seed,
          targets: input.liftTargets!,
          confirmed,
        }
        return { card, conversion: conversionOf(card), source: 'snapshot-counts', path: snapPath }
      }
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

export function scorecardPath(outDir: string, app: string, seed: number): string {
  return join(outDir, `${app}-seed${seed}-grey-box.json`)
}

export function metaPath(outDir: string, app: string, seed: number): string {
  return join(outDir, `${app}-seed${seed}-grey-box.meta.json`)
}

export function snapshotDir(root: string, app: string, seed: number): string {
  return join(root, `${app}-seed${seed}-grey-box`)
}

export function hasSnapshot(dir: string): boolean {
  return existsSync(join(dir, 'snapshot.json'))
}

/**
 * Prefer the checkpoint with the most runtime-confirmed floor findings. The post-floor capture
 * is taken at the boundary and can precede floor confirmations; `planner-round-N` carries them.
 * Falling back to the base directory keeps old single-checkpoint snapshots working.
 */
export function bestSnapshotDir(dir: string): string | null {
  if (!existsSync(dir)) return null
  const runtimeConfirmed = (candidate: string): number => {
    const snapshot = readJson<{ counts?: { runtimeConfirmed?: number } }>(
      join(candidate, 'snapshot.json'),
    )
    return snapshot?.counts?.runtimeConfirmed ?? 0
  }
  let best: string | null = hasSnapshot(dir) ? dir : null
  let bestCount = best ? runtimeConfirmed(best) : -1
  try {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isDirectory() || !/^planner-round-\d+$/.test(entry.name)) continue
      const candidate = join(dir, entry.name)
      if (!hasSnapshot(candidate)) continue
      const count = runtimeConfirmed(candidate)
      if (count > bestCount) {
        best = candidate
        bestCount = count
      }
    }
  } catch {
    /* unreadable directory means no checkpoint */
  }
  return best
}
