// Pure scope-review model for the consent sheet (`consent.tsx`): scan-mode presets, default host
// selection from the server-authoritative ranking, and the scope command builder.
import { useMemo } from 'react'
import type { ApprovalPolicy, CapabilityTier } from '../../../domain.ts'
import { runModeOf } from '../../run-state.ts'
import type { RunMode } from '../../run-state.ts'
import { useRun } from '../data.tsx'
import type { Command } from '../data.tsx'
import { plural } from '../format.ts'

export const PUBLIC_MAX_RPS_CAP = 20

const DEFAULT_SCAN_MODE_GOALS: ReadonlySet<string> = new Set([
  'Map endpoints, API routes, and client bundles, and verify read-only exposures and cross-account reads without state-changing requests.',
  'Run safe active checks, auth/access-control probes, and high-impact proofs while pausing for human approval before risky state-changing actions.',
  'Run all in-scope active probes, mutations, and race bursts automatically with full audit logs and no approval pauses.',
])

/** True when a run has an operator-authored goal distinct from the built-in scan mode presets. */
export function isCustomRunGoal(goal: string | null | undefined): boolean {
  const trimmed = (goal ?? '').trim()
  return trimmed.length > 0 && !DEFAULT_SCAN_MODE_GOALS.has(trimmed)
}

export type ScanModeKey = Exclude<RunMode, 'offline'>

export function draftScanMode(d: {
  capabilityTier: CapabilityTier
  approvalPolicy: ApprovalPolicy
}): ScanModeKey {
  const mode = runModeOf(d)
  return mode === 'offline' ? 'passive' : mode
}

/** Compact live summary shown on the left of the sticky Scope Review action bar. */
export function consentStickySummary(input: {
  discovery: boolean
  hostCount: number
  capabilityTier: CapabilityTier
  approvalPolicy: ApprovalPolicy
}): string {
  if (input.discovery) {
    return `${plural(input.hostCount, 'seed')} · Discovery`
  }
  const mode = draftScanMode({
    capabilityTier: input.capabilityTier,
    approvalPolicy: input.approvalPolicy,
  })
  const modeLabel =
    mode === 'passive' ? 'Passive' : mode === 'autonomous' ? 'Autonomous' : 'Supervised'
  const policyLabel =
    mode === 'passive'
      ? 'Read-only'
      : mode === 'autonomous'
        ? 'Auto-approve in scope'
        : input.approvalPolicy === 'strict'
          ? 'Approve every write'
          : 'Ask before risky actions'
  return `${plural(input.hostCount, 'host')} · ${modeLabel} · ${policyLabel}`
}

/** True when no test accounts exist and active/authenticated checks are enabled. */
export function shouldShowZeroPersonaWarning(
  detail: {
    personas?: readonly unknown[] | null
    run?: { capabilityTier?: CapabilityTier } | null
  },
  capabilityTier?: CapabilityTier,
): boolean {
  return !detail.personas?.length && (capabilityTier ?? detail.run?.capabilityTier ?? 0) >= 2
}

export interface Draft {
  assetIds: string[]
  capabilityTier: CapabilityTier
  approvalPolicy: ApprovalPolicy
  approvedPersonaIds: string[]
  budgetUsd: number
  budgetRequests: number
  maxRpsPerOrigin: number
}

/**
 * Resolve default checked candidate IDs for scope review: the approved scope once a revision
 * exists, else the server-authoritative ranking (`computeServerScopeRanking`, full PSL) filtered
 * to live candidates.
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

/** Hosts and default selection for the scope sheet, per phase. */
export function useScopeModel() {
  const { detail } = useRun()
  const r = detail.run
  const p = detail.project
  const serverRecommendedIds = detail.recommendedScopeAssetIds
  const rankedAssets = detail.rankedAssets
  return useMemo(() => {
    const discovery = r.phase === 'consent'
    const rankedById = new Map(rankedAssets.map(a => [a.id, a]))
    const hosts = discovery
      ? p.seeds.map(s => ({
          id: s,
          origin: s,
          thirdParty: false,
          source: 'Project seed',
          externalCname: null as string | null,
          dnsSource: null as unknown,
          sameApexOutsideAnchor: false,
        }))
      : r.candidates.map(c => ({
          id: c.id,
          origin: c.origin,
          thirdParty: c.thirdParty,
          source: c.source,
          externalCname: c.dnsSource?.externalAliases?.[0] ?? null,
          dnsSource: c.dnsSource ?? null,
          sameApexOutsideAnchor: rankedById.get(c.id)?.sameApexOutsideAnchor ?? false,
        }))
    const defaults = defaultScopeAssetIds(r, serverRecommendedIds)
    return { discovery, hosts, defaults }
  }, [r, p, serverRecommendedIds, rankedAssets])
}

export function initialDraft(
  r: ReturnType<typeof useRun>['detail']['run'],
  defaults: string[],
  rpsMax: number,
): Draft {
  return {
    assetIds: defaults,
    capabilityTier: r.capabilityTier,
    approvalPolicy: r.approvalPolicy ?? 'auto_review',
    approvedPersonaIds: [...r.approvedPersonaIds],
    budgetUsd: r.budgetUsd,
    budgetRequests: r.budgetRequests,
    maxRpsPerOrigin: Math.min(r.maxRpsPerOrigin, rpsMax),
  }
}

export function scopeCommand(
  r: ReturnType<typeof useRun>['detail']['run'],
  d: Draft,
  opts: { saveProject?: boolean; scopeOnly?: boolean; expectedScopeRevision?: number } = {},
): Command {
  const { saveProject = false, scopeOnly = false, expectedScopeRevision = r.scopeRevision } = opts
  return {
    action: 'scope',
    assetIds: d.assetIds,
    expectedScopeRevision,
    consent: true,
    saveProject,
    capabilityTier: d.capabilityTier,
    approvalPolicy: d.approvalPolicy,
    approvedPersonaIds: d.capabilityTier >= 2 ? d.approvedPersonaIds : [],
    ...(scopeOnly
      ? {}
      : {
          budgetUsd: d.budgetUsd,
          budgetRequests: d.budgetRequests,
          maxRpsPerOrigin: d.maxRpsPerOrigin,
        }),
  }
}

/**
 * Determine whether background subdomain discovery is currently in flight for a run in review.
 * Combines the `runData` snapshot flag (`initialPending`) with live SSE events so the banner
 * shows immediately on instant navigation and clears as soon as `discovery.subdomains_discovered` arrives.
 */
export function isSubdomainDiscoveryActive(
  phase: string,
  initialPending: boolean | undefined,
  events: readonly { id: number; kind: string }[],
): boolean {
  if (phase !== 'review') return false
  let liveStartedId = -1
  let liveDiscoveredId = -1
  for (const ev of events) {
    if (ev.kind === 'discovery.subdomains_started' && ev.id > liveStartedId) liveStartedId = ev.id
    if (ev.kind === 'discovery.subdomains_discovered' && ev.id > liveDiscoveredId)
      liveDiscoveredId = ev.id
  }
  if (liveDiscoveredId > liveStartedId) return false
  if (liveStartedId > liveDiscoveredId) return true
  return Boolean(initialPending)
}
