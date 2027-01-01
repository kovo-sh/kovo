// Pure model of the start sheet (`consent.tsx`): the hosts a start covers, its summary line and its account warning.
import type { ApprovalPolicy, CapabilityTier } from '../../../domain.ts'
import { runModeMeta, runModeOf } from '../../run-state.ts'
import { DEFAULT_SCAN_MODE_GOAL_TITLES, plural } from '../format.ts'

/** True when a run has an operator-authored goal distinct from the built-in scan mode presets. */
export function isCustomRunGoal(goal: string | null | undefined): boolean {
  const trimmed = (goal ?? '').trim()
  return trimmed.length > 0 && !DEFAULT_SCAN_MODE_GOAL_TITLES.has(trimmed)
}

/** Compact summary on the left of the sticky action bar. */
export function consentStickySummary(input: {
  discovery: boolean
  hostCount: number
  capabilityTier: CapabilityTier
  approvalPolicy: ApprovalPolicy
}): string {
  if (input.discovery) return `${plural(input.hostCount, 'seed')} · Discovery`
  return `${plural(input.hostCount, 'host')} · ${runModeMeta[runModeOf(input)].label}`
}

/** True when a run that can sign in was created without a test account. */
export function shouldShowZeroPersonaWarning(run: {
  capabilityTier: CapabilityTier
  approvedPersonaIds: readonly string[]
}): boolean {
  return run.capabilityTier >= 2 && run.approvedPersonaIds.length === 0
}

/**
 * The hosts a start covers: the approved scope once a revision exists, else the server's ranking
 * (`computeServerScopeRanking`) filtered to live candidates.
 */
export function defaultScopeAssetIds(
  run: {
    scopeRevision: number
    approved: readonly string[]
    candidates: readonly { id: string }[]
  },
  serverRecommendedIds: readonly string[],
): string[] {
  if (run.scopeRevision > 0) return [...run.approved]
  const validIds = new Set(run.candidates.map(c => c.id))
  return serverRecommendedIds.filter(assetId => validIds.has(assetId))
}
