// Pure scope-review model for the consent sheet (`consent.tsx`): scan-mode presets, the
// lightweight PSL fallback ranking, default host selection, and the scope command builder.
import { useMemo } from 'react'
import type { ApprovalPolicy, CapabilityTier } from '../../../domain.ts'
import { runModeOf } from '../../run-state.ts'
import type { RunMode } from '../../run-state.ts'
import { useRun } from '../data.tsx'
import type { Command } from '../data.tsx'
import { plural } from '../format.ts'

export const PUBLIC_MAX_RPS_CAP = 20
export const MAX_AUTO_SELECT_HOSTS = 30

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

// Lightweight client fallback for standalone unit tests when server-authoritative PSL
// ranking (`detail.recommendedScopeAssetIds` / `detail.highSignalScopeAssetIds`) is absent.
// Authoritative full-PSL ranking runs strictly on the server in `src/actions.ts`.
const PSL_RULES: ReadonlySet<string> = new Set(
  'co.uk org.uk gov.uk ac.uk com.au net.au org.au co.jp ne.jp or.jp com.br co.nz co.za co.in com.sg com.hk com.mx com.tw co.kr vercel.app netlify.app github.io pages.dev fly.dev herokuapp.com onrender.com workers.dev web.app firebaseapp.com run.app appspot.com azurewebsites.net cloudfront.net amazonaws.com railway.app glitch.me'.split(
    ' ',
  ),
)
const FALLBACK_MULTI_TENANT_SUFFIXES: ReadonlySet<string> = new Set([...PSL_RULES].slice(19))

function extractFallbackHost(raw: string): string {
  const t = raw.trim()
  if (!t) return ''
  try {
    return (
      /^[a-z][a-z0-9+.-]*:\/\//i.test(t)
        ? new URL(t).hostname
        : t.replace(/\/.*$/, '').replace(/:\d+$/, '')
    )
      .toLowerCase()
      .replace(/\.+$/, '')
  } catch {
    return ''
  }
}

export function isMultiTenantPublicSuffix(hostname: string): boolean {
  const h = extractFallbackHost(hostname)
  if (!h || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) || h.includes(':')) return false
  for (const suffix of FALLBACK_MULTI_TENANT_SUFFIXES) {
    if (h === suffix || h.endsWith(`.${suffix}`)) return true
  }
  return false
}

export function registrableApex(hostOrOrigin: string): string | null {
  const h = extractFallbackHost(hostOrOrigin)
  if (!h || h === 'localhost' || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) || h.includes(':')) return null
  const labels = h.split('.').filter(Boolean)
  if (labels.length < 2) return null
  const suffixLen = labels.length >= 2 && PSL_RULES.has(labels.slice(-2).join('.')) ? 2 : 1
  return labels.length <= suffixLen ? null : labels.slice(-(suffixLen + 1)).join('.')
}

const SCOPE_TIER1 = new Set([
  'api',
  'app',
  'auth',
  'admin',
  'billing',
  'oauth',
  'sso',
  'login',
  'portal',
  'dashboard',
  'console',
  'graphql',
  'gateway',
  'accounts',
  'account',
])
const SCOPE_NOISY_RE = /(?:^|\.)(?:(?:pr|deploy-preview|preview)-\d+|[a-z0-9-]+-\d{3,})(?:\.|$)/i

export function rankScopeAssets<
  T extends {
    id?: string
    origin: string
    source?: string
    thirdParty?: boolean
    dnsSource?: unknown
  },
>(
  assets: readonly T[],
  seedOrigins: readonly string[],
  options: { maxAssets?: number } = {},
): Array<{
  asset: T
  score: number
  apex: string | null
  sameApexAsSeed: boolean
  depth: number
  noisy: boolean
}> {
  const seedHosts = new Set(seedOrigins.map(extractFallbackHost).filter(Boolean))
  const seedApexes = new Set(
    seedOrigins
      .map(registrableApex)
      .filter((a): a is string => Boolean(a && !isMultiTenantPublicSuffix(a))),
  )
  const ranked = assets
    .map((asset, idx) => {
      const h = extractFallbackHost(asset.origin)
      const apex = registrableApex(asset.origin)
      const isDisc =
        asset.source === 'subdomain_discovery' ||
        asset.source === 'phase0_ct_discovery' ||
        asset.source === 'phase0_subdomain_discovery'
      const exactSeed = seedHosts.has(h) && !isDisc
      const sameApexAsSeed =
        exactSeed || (!isMultiTenantPublicSuffix(h) && apex !== null && seedApexes.has(apex))
      const prefix = apex && h.endsWith(`.${apex}`) ? h.slice(0, -(apex.length + 1)) : ''
      const depth = prefix ? prefix.split('.').filter(Boolean).length : 0
      const noisy = prefix ? SCOPE_NOISY_RE.test(prefix) : false
      const src = (asset.source ?? '').toLowerCase()
      let score =
        exactSeed || src === 'project seed' || (!asset.dnsSource && !isDisc && src === '')
          ? 1000
          : /repo|spec|openapi|swagger|github|graphql/.test(src)
            ? 850
            : noisy
              ? 50
              : SCOPE_TIER1.has(prefix.split('.')[0] ?? '')
                ? 700
                : Math.max(100, 440 - depth * 40)
      if (seedOrigins.length > 0 && !sameApexAsSeed) score -= 200
      if (asset.thirdParty) score -= 500
      return { asset, score, apex, sameApexAsSeed, depth, noisy, idx }
    })
    .sort(
      (a, b) =>
        b.score - a.score ||
        a.depth - b.depth ||
        a.asset.origin.localeCompare(b.asset.origin) ||
        a.idx - b.idx,
    )
  const limited =
    options.maxAssets !== undefined
      ? ranked.slice(0, Math.max(0, Math.floor(options.maxAssets)))
      : ranked
  return limited.map(({ asset, score, apex, sameApexAsSeed, depth, noisy }) => ({
    asset,
    score,
    apex,
    sameApexAsSeed,
    depth,
    noisy,
  }))
}

/**
 * Resolve default checked candidate IDs for scope review.
 * Consumes server-authoritative `options.serverRecommendedIds` (computed with full PSL in
 * `src/actions.ts`) when present, with a small pure fallback for standalone unit tests.
 */
export function defaultScopeAssetIds(
  run: {
    scopeRevision: number
    approved: readonly string[]
    candidates: readonly {
      id: string
      origin: string
      source?: string
      thirdParty: boolean
      includeSubdomains?: boolean
      dnsSource?: unknown
    }[]
  },
  projectDefaultScope: readonly string[],
  options?: {
    includeSubdomainOrigins?: readonly string[]
    maxAutoSelect?: number
    serverRecommendedIds?: readonly string[]
    /** Explicitly approved Inventory origins pinned even when `projectDefaultScope` is not passed (high-signal). */
    approvedOrigins?: readonly string[]
    /** Bound persona starting origins (server `scopePersonaOrigins`); pinned when first-party. */
    personaOrigins?: readonly string[]
  },
): string[] {
  if (run.scopeRevision > 0) return [...run.approved]
  if (options?.serverRecommendedIds) {
    const validIds = new Set(run.candidates.map(c => c.id))
    return options.serverRecommendedIds.filter(assetId => validIds.has(assetId))
  }

  const cap = Math.max(1, Math.min(options?.maxAutoSelect ?? 30, 30))
  const extractHostname = (origin: string): string => {
    try {
      return new URL(origin).hostname.toLowerCase().replace(/\.$/, '')
    } catch {
      return origin
        .replace(/^https?:\/\//i, '')
        .replace(/\/.*$/, '')
        .replace(/:\d+$/, '')
        .toLowerCase()
        .replace(/\.$/, '')
    }
  }
  const fallbackMultiTenant = new Set(
    'vercel.app netlify.app github.io pages.dev fly.dev herokuapp.com onrender.com workers.dev web.app firebaseapp.com run.app appspot.com azurewebsites.net cloudfront.net amazonaws.com railway.app glitch.me zendesk.com atlassian.net gitbook.io shopify.com myshopify.com statuspage.io'.split(
      ' ',
    ),
  )
  const fallbackPublicSuffixes = new Set(
    'co.uk org.uk gov.uk ac.uk com.au net.au org.au co.jp ne.jp or.jp com.br co.nz co.za co.in com.sg com.hk com.mx com.tw co.kr'.split(
      ' ',
    ),
  )
  const isMultiTenant = (hostname: string): boolean => {
    if (typeof isMultiTenantPublicSuffix === 'function' && isMultiTenantPublicSuffix(hostname))
      return true
    for (const suffix of fallbackMultiTenant) {
      if (hostname === suffix || hostname.endsWith(`.${suffix}`)) return true
    }
    return false
  }
  const isLocalOrIp = (hostname: string): boolean =>
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.home.arpa') ||
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) ||
    hostname.includes(':')
  const isBarePublicSuffix = (hostname: string): boolean =>
    !hostname.includes('.') ||
    fallbackPublicSuffixes.has(hostname) ||
    (typeof PSL_RULES !== 'undefined' && PSL_RULES.has(hostname))
  /** Strict host-anchor fallback mirroring server `autoAdmitAnchorForOrigin` (R3-H-8). */
  const resolveAutoAdmitAnchor = (origin: string): string | null => {
    const h = extractHostname(origin)
    if (isLocalOrIp(h) || isMultiTenant(h) || isBarePublicSuffix(h)) return null
    const anchor = h.startsWith('www.') ? h.slice(4) : h
    if (!anchor || isLocalOrIp(anchor) || isMultiTenant(anchor) || isBarePublicSuffix(anchor))
      return null
    return anchor
  }
  const isDiscoveredSubdomain = (source?: string): boolean =>
    source === 'subdomain_discovery' ||
    source === 'phase0_ct_discovery' ||
    source === 'phase0_subdomain_discovery'
  // Mirrors server `computeServerScopeRanking` pinning: approved Inventory hosts as-is, bound
  // persona hosts when first-party, always ahead of the ranked fill.
  const originKey = (raw: string): string | null => {
    try {
      const url = new URL(raw)
      if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
      return url.origin.toLowerCase().replace(/\.(?=(?::\d+)?$)/, '')
    } catch {
      return null
    }
  }
  const keysOf = (list: readonly string[] | undefined) =>
    new Set((list ?? []).map(originKey).filter((k): k is string => k !== null))
  const approvedKeys = keysOf([...projectDefaultScope, ...(options?.approvedOrigins ?? [])])
  const personaKeys = keysOf(options?.personaOrigins)
  const pinnedIds = run.candidates
    .filter(c => {
      const key = originKey(c.origin)
      return key !== null && (approvedKeys.has(key) || (!c.thirdParty && personaKeys.has(key)))
    })
    .map(c => c.id)
  const pinnedSet = new Set(pinnedIds)
  const withPinned = (ids: readonly string[]): string[] => [...new Set([...pinnedIds, ...ids])]
  const isBulkDnsImport = (c: { source?: string; dnsSource?: unknown }): boolean =>
    Boolean(c.dnsSource) && !isDiscoveredSubdomain(c.source)

  const seedOriginsForRank: string[] = []
  const autoAdmitAnchors = new Set<string>()
  for (const origin of options?.includeSubdomainOrigins ?? []) {
    seedOriginsForRank.push(origin)
    const anchor = resolveAutoAdmitAnchor(origin)
    if (anchor) autoAdmitAnchors.add(anchor)
  }
  for (const c of run.candidates) {
    if (c.includeSubdomains && !c.thirdParty) {
      seedOriginsForRank.push(c.origin)
      const anchor = resolveAutoAdmitAnchor(c.origin)
      if (anchor) autoAdmitAnchors.add(anchor)
    } else if (!c.thirdParty && !isBulkDnsImport(c) && !isDiscoveredSubdomain(c.source)) {
      seedOriginsForRank.push(c.origin)
    }
  }

  const matchesAnchoredParent = (origin: string): boolean => {
    if (autoAdmitAnchors.size === 0) return false
    const h = extractHostname(origin)
    if (!h) return false
    for (const anchor of autoAdmitAnchors) {
      if (h.endsWith(`.${anchor}`)) return true
    }
    return false
  }

  const pickRanked = (
    list: readonly {
      id: string
      origin: string
      source?: string
      thirdParty?: boolean
      dnsSource?: unknown
    }[],
    limit: number,
  ): string[] => {
    if (limit <= 0) return []
    if (list.length <= limit) return list.map(c => c.id)
    if (typeof rankScopeAssets === 'function') {
      const chosen = new Set(
        rankScopeAssets(list, seedOriginsForRank, { maxAssets: limit }).map(r => r.asset.id),
      )
      return list.filter(c => chosen.has(c.id)).map(c => c.id)
    }
    const t1 = new Set([
      'api',
      'app',
      'auth',
      'admin',
      'billing',
      'oauth',
      'sso',
      'login',
      'portal',
      'dashboard',
      'console',
      'graphql',
      'gateway',
      'accounts',
      'account',
    ])
    const noisyRe = /^(?:pr-\d+|deploy-preview-\d+|preview-\d+|[a-z0-9-]+-\d{3,})(?:\.|$)/i
    const scoreOf = (c: { origin: string; source?: string; dnsSource?: unknown }) => {
      const src = (c.source ?? '').toLowerCase()
      if (src === 'project seed' || (!c.dnsSource && !isDiscoveredSubdomain(c.source))) return 1000
      const h = extractHostname(c.origin)
      if (noisyRe.test(h)) return 50
      return t1.has(h.split('.')[0] ?? '') ? 700 : 300
    }
    const chosen = new Set(
      list
        .map((c, idx) => ({ id: c.id, score: scoreOf(c), idx }))
        .sort((a, b) => b.score - a.score || a.idx - b.idx)
        .slice(0, limit)
        .map(r => r.id),
    )
    return list.filter(c => chosen.has(c.id)).map(c => c.id)
  }

  if (projectDefaultScope.length > 0) {
    const savedIds = withPinned([])
    if (autoAdmitAnchors.size === 0) return savedIds
    const savedSet = new Set(savedIds)
    const extraSubs = run.candidates.filter(
      a =>
        !savedSet.has(a.id) &&
        !a.thirdParty &&
        isDiscoveredSubdomain(a.source) &&
        matchesAnchoredParent(a.origin),
    )
    return withPinned(pickRanked(extraSubs, Math.max(0, cap - savedIds.length)))
  }

  const hasExplicitParentConfig = options?.includeSubdomainOrigins !== undefined
  const eligible = run.candidates.filter(a => {
    if (pinnedSet.has(a.id)) return false
    if (a.thirdParty) return false
    if (isBulkDnsImport(a)) return false
    if (isDiscoveredSubdomain(a.source)) {
      if (autoAdmitAnchors.size > 0) return matchesAnchoredParent(a.origin)
      return !hasExplicitParentConfig
    }
    return true
  })

  return withPinned(pickRanked(eligible, cap - pinnedIds.length))
}

/**
 * Determine whether a candidate host is a same-apex sibling outside every seed's
 * auto-admit host anchor (R3-H-8). Prefers server-authoritative `rankedAssets` metadata
 * from `runData` when present, with a deterministic client fallback.
 */
export function isSameApexOutsideAnchor(
  candidate: { id: string; origin: string; thirdParty: boolean; source?: string },
  rankedById: ReadonlyMap<string, { sameApexAsSeed: boolean; sameApexOutsideAnchor?: boolean }>,
  seedOrigins: readonly string[],
): boolean {
  if (candidate.thirdParty) return false
  const ranked = rankedById.get(candidate.id)
  if (ranked && typeof ranked.sameApexOutsideAnchor === 'boolean') {
    return ranked.sameApexOutsideAnchor
  }
  const h = extractFallbackHost(candidate.origin)
  if (!h || isMultiTenantPublicSuffix(h)) return false
  const seedHosts = new Set<string>()
  const seedAnchors = new Set<string>()
  const seedApexes = new Set<string>()
  for (const s of seedOrigins) {
    const sh = extractFallbackHost(s)
    if (!sh) continue
    seedHosts.add(sh)
    const anchor = sh.startsWith('www.') ? sh.slice(4) : sh
    if (anchor && !isMultiTenantPublicSuffix(anchor)) seedAnchors.add(anchor)
    const apex = registrableApex(s)
    if (apex && !isMultiTenantPublicSuffix(apex)) seedApexes.add(apex)
  }
  if (seedHosts.has(h)) return false
  for (const anchor of seedAnchors) {
    if (h === anchor || h.endsWith(`.${anchor}`)) return false
  }
  const candidateApex = registrableApex(candidate.origin)
  return Boolean(candidateApex && seedApexes.has(candidateApex))
}

/** Hosts and default selection for the scope sheet, per phase. */
export function useScopeModel() {
  const { detail } = useRun()
  const r = detail.run
  const p = detail.project
  const includeSubdomainOrigins = detail.includeSubdomainOrigins ?? []
  const serverRecommendedIds = detail.recommendedScopeAssetIds
  const rankedAssets = detail.rankedAssets
  const scopePersonaOrigins = detail.scopePersonaOrigins
  return useMemo(() => {
    const discovery = r.phase === 'consent'
    const rankedById = new Map((rankedAssets ?? []).map(a => [a.id, a]))
    const anchorSeeds = includeSubdomainOrigins.length > 0 ? includeSubdomainOrigins : p.seeds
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
          sameApexOutsideAnchor: isSameApexOutsideAnchor(c, rankedById, anchorSeeds),
        }))
    const defaults = defaultScopeAssetIds(r, p.defaultScope, {
      includeSubdomainOrigins,
      maxAutoSelect: MAX_AUTO_SELECT_HOSTS,
      serverRecommendedIds,
      personaOrigins: scopePersonaOrigins,
    })
    return { discovery, hosts, defaults, includeSubdomainOrigins }
  }, [r, p, includeSubdomainOrigins, serverRecommendedIds, rankedAssets, scopePersonaOrigins])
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
