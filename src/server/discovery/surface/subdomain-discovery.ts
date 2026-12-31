import { randomBytes } from 'node:crypto'
import { resolve4, resolve6 } from 'node:dns/promises'
import { isMultiTenantPublicSuffix, registrableApex } from '../../public-suffix.ts'
import type { EndpointSource } from '../../../domain.ts'
import type { Store } from '../../store.ts'
import { isDiscoveredSubdomainSource } from '../../../shared/subdomain-source.ts'
import {
  discoverApexSubdomains,
  probeWildcardDns,
  type ApexDiscoveryPass,
  type WildcardDnsProbe,
} from './subdomain-discovery-apex.ts'
import { buildDnsSource } from './subdomain-discovery-apply.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  extractOriginHostname,
  normalizeCandidateHost,
  rankAndCapCandidates,
  sprawlPatternKey,
  subdomainPrefixScore,
} from './subdomain-discovery-candidates.ts'
import {
  combineSignals,
  lookupDnsRecords,
  mergeDnsLookups,
  resolveCnameChain,
  withTimeout,
} from './subdomain-discovery-dns.ts'
import {
  classifyThirdPartyCname,
  extractDiscoverableApex,
  formatSubdomainOrigin,
  isMultiTenantSaasHost,
  isPublicDiscoverableOrigin,
  normalizeHostname,
} from './subdomain-discovery-hosts.ts'
import type {
  DiscoveredSubdomain,
  DnsLookupResult,
  SubdomainDiscoveryOptions,
  SubdomainDiscoveryResult,
  SubdomainDnsResolver,
} from './subdomain-discovery-types.ts'

export { icannRegistrableDomain, isMultiTenantPublicSuffix, registrableApex } from '../../public-suffix.ts'
export { isDiscoveredSubdomainSource }
export { applyDiscoveredSubdomainsToRun, type AppliedSubdomainDiscovery } from './subdomain-discovery-apply.ts'
export { collapseSprawlCandidates } from './subdomain-discovery-candidates.ts'
export {
  apexDomainOfHost,
  autoAdmitAnchorForOrigin,
  classifyThirdPartyCname,
  extractDiscoverableApex,
  formatSubdomainOrigin,
  isMultiTenantSaasHost,
  isMultiTenantSaasOrigin,
  isPublicDiscoverableOrigin,
  matchesAutoAdmitAnchor,
} from './subdomain-discovery-hosts.ts'
export type {
  DiscoveredSubdomain,
  DnsLookupResult,
  SubdomainDiscoveryOptions,
  SubdomainDiscoveryResult,
  SubdomainDiscoverySource,
  SubdomainDnsResolver,
  ThirdPartyCnameClassification,
} from './subdomain-discovery-types.ts'

const DEFAULT_CT_TIMEOUT_MS = 15_000
const DEFAULT_CERTSPOTTER_TIMEOUT_MS = 10_000
const DEFAULT_HACKERTARGET_TIMEOUT_MS = 8_000
const DEFAULT_RETRY_DELAY_MS = 350
const DEFAULT_DNS_TIMEOUT_MS = 3_000
const DEFAULT_DNS_CONCURRENCY = 12
const DEFAULT_MAX_CANDIDATES = 80
const DEFAULT_RUN_DISCOVERY_TIMEOUT_MS = 15_000


export interface ScopeRankableAsset {
  id?: string
  origin: string
  source?: string
  thirdParty?: boolean
  includeSubdomains?: boolean
  dnsSource?: unknown
}

export interface ScopeRankingOptions {
  includeThirdParty?: boolean
  includeBulkDns?: boolean
}

export interface RankedScopeAsset<T extends ScopeRankableAsset = ScopeRankableAsset> {
  asset: T
  score: number
  apex: string | null
  sameApexAsSeed: boolean
  depth: number
  noisy: boolean
}

/**
 * Declared-surface sources (`EndpointSource` members a repo / spec declares): an asset sourced from one ranks just
 * below seeds. Exact enum members, never substrings of free-form operator text.
 */
const DECLARED_SURFACE_SOURCES: Readonly<Partial<Record<EndpointSource, true>>> = { openapi: true, graphql: true, repo_ast: true }

function canonicalOriginKey(origin: string): string {
  try {
    return new URL(origin).origin.toLowerCase()
  } catch {
    return origin.trim().toLowerCase().replace(/\/+$/, '')
  }
}

/**
 * Canonical PSL-backed scope ranking helper for Scope Review (`consent.tsx`) and
 * server-side asset prioritization:
 * - Resolves registrable apex via PSL (correctly handling `.co.uk`, `.com.au`,
 *   multi-part ccTLDs, nested subdomains, and non-443 origins).
 * - Refuses to collapse shared multi-tenant PSL private suffixes (`*.vercel.app`,
 *   `*.github.io`, etc.) across unrelated tenants.
 * - Computes subdomain depth relative to the PSL registrable apex so multi-part
 *   ccTLDs (`api.acme.co.uk`) are never penalized relative to `.com` domains.
 * - Ranks seeds > repo/spec > exact apex > subdomains by label depth (a generated prefix shape repeated in the set
 *   ranks after unique shapes of the same depth) > foreign apex / third-party CNAMEs.
 */
export function rankScopeAssets<T extends ScopeRankableAsset>(
  assets: readonly T[],
  seedOrigins: readonly string[],
  options: ScopeRankingOptions = {},
): RankedScopeAsset<T>[] {
  const seedOriginSet = new Set(seedOrigins.map(canonicalOriginKey))
  const seedHostSet = new Set(seedOrigins.map(extractOriginHostname).filter(Boolean))
  const seedApexes = new Set<string>()
  for (const seed of seedOrigins) {
    const seedHost = extractOriginHostname(seed)
    if (!seedHost || isMultiTenantPublicSuffix(seedHost)) continue
    const apex = registrableApex(seed)
    if (apex && !isMultiTenantPublicSuffix(apex)) {
      seedApexes.add(apex)
    }
  }

  const ranked: Array<RankedScopeAsset<T> & { _idx: number; _hostLen: number; _shape: string | null }> = []

  for (let idx = 0; idx < assets.length; idx += 1) {
    const asset = assets[idx]!
    if (options.includeThirdParty === false && asset.thirdParty) continue
    const isBulkDns = Boolean(asset.dnsSource) && !isDiscoveredSubdomainSource(asset.source)
    if (options.includeBulkDns === false && isBulkDns) continue

    const host = extractOriginHostname(asset.origin)
    const apex = registrableApex(asset.origin)
    const originKey = canonicalOriginKey(asset.origin)
    const isExactSeed = seedOriginSet.has(originKey) || (seedHostSet.has(host) && !isDiscoveredSubdomainSource(asset.source))
    const isSharedTenant = host ? isMultiTenantPublicSuffix(host) : false
    const sameApexAsSeed = isExactSeed || (
      !isSharedTenant && apex !== null && seedApexes.has(apex)
    )

    let relativePrefix = ''
    let depth = 0
    if (apex && host === apex) {
      depth = 0
    } else if (apex && host.endsWith(`.${apex}`)) {
      relativePrefix = host.slice(0, -(apex.length + 1))
      depth = relativePrefix.split('.').filter(Boolean).length
    } else if (host) {
      const parts = host.split('.').filter(Boolean)
      depth = Math.max(0, parts.length - 2)
      relativePrefix = depth > 0 ? parts.slice(0, depth).join('.') : ''
    }

    const noisy = relativePrefix ? sprawlPatternKey(relativePrefix) !== null : false

    const src = (asset.source ?? '').toLowerCase()
    let score: number
    if (isExactSeed || src === 'project seed' || (!asset.dnsSource && !isDiscoveredSubdomainSource(asset.source) && src === '')) {
      score = 1000
    } else if (Object.hasOwn(DECLARED_SURFACE_SOURCES, src)) {
      score = 850
    } else if (depth === 0 && sameApexAsSeed) {
      score = 760
    } else {
      score = subdomainPrefixScore(relativePrefix)
    }

    if (seedOrigins.length > 0 && !sameApexAsSeed) {
      score -= 200
    }
    if (asset.thirdParty) {
      score -= 500
    }

    ranked.push({
      asset,
      score,
      apex,
      sameApexAsSeed,
      depth,
      noisy,
      _idx: idx,
      _hostLen: host.length,
      _shape: relativePrefix && apex ? `${apex}|${sprawlPatternKey(relativePrefix) ?? ''}` : null,
    })
  }

  // Sprawl is a property of the candidate SET: a generated prefix shape seen 2+ times under one apex ranks after every
  // unique-shape host of the same score (structural `sprawlPatternKey`, no first-label vocabulary).
  const shapeCounts = new Map<string, number>()
  for (const r of ranked) {
    if (r._shape !== null && !r._shape.endsWith('|')) shapeCounts.set(r._shape, (shapeCounts.get(r._shape) ?? 0) + 1)
  }
  const repeated = (r: { _shape: string | null }): number =>
    r._shape !== null && (shapeCounts.get(r._shape) ?? 0) >= 2 ? 1 : 0
  ranked.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score
    if (repeated(a) !== repeated(b)) return repeated(a) - repeated(b)
    if (a.depth !== b.depth) return a.depth - b.depth
    if (a._hostLen !== b._hostLen) return a._hostLen - b._hostLen
    const cmp = a.asset.origin.localeCompare(b.asset.origin)
    return cmp !== 0 ? cmp : a._idx - b._idx
  })

  return ranked.map(({ asset, score, apex, sameApexAsSeed, depth, noisy }) => ({
    asset,
    score,
    apex,
    sameApexAsSeed,
    depth,
    noisy,
  }))
}

export function extractCertspotterCandidates(
  entries: readonly { dns_names?: unknown }[],
  apex: string,
  excludedHosts: ReadonlySet<string>,
  maxCandidates = DEFAULT_MAX_CANDIDATES,
): string[] {
  const normalizedApex = normalizeHostname(apex)
  const found = new Set<string>()
  for (const entry of entries) {
    if (!Array.isArray(entry?.dns_names)) continue
    for (const raw of entry.dns_names) {
      if (typeof raw !== 'string') continue
      const host = normalizeCandidateHost(raw, normalizedApex, excludedHosts)
      if (host) found.add(host)
    }
  }
  return rankAndCapCandidates(found, normalizedApex, maxCandidates)
}

export function extractHackerTargetCandidates(
  body: string,
  apex: string,
  excludedHosts: ReadonlySet<string>,
  maxCandidates = DEFAULT_MAX_CANDIDATES,
): { hosts: string[]; rateLimitedOrError: string | null } {
  const normalizedApex = normalizeHostname(apex)
  const trimmed = body.trim()
  if (!trimmed) return { hosts: [], rateLimitedOrError: null }
  const found = new Set<string>()
  // Structural, vendor-agnostic: a body with no `host,ip` record is an upstream refusal/error message.
  let records = 0
  for (const line of trimmed.split(/\r?\n/)) {
    const cleanLine = line.trim()
    const commaIdx = cleanLine.indexOf(',')
    if (commaIdx <= 0) continue
    records += 1
    const hostToken = cleanLine.slice(0, commaIdx)
    const host = normalizeCandidateHost(hostToken, normalizedApex, excludedHosts)
    if (host) found.add(host)
  }
  if (records === 0) return { hosts: [], rateLimitedOrError: trimmed.slice(0, 120) }
  return { hosts: rankAndCapCandidates(found, normalizedApex, maxCandidates), rateLimitedOrError: null }
}

/** System resolver. NXDOMAIN / NODATA resolve empty; an outage rejects or stays `failed` in `cnames` (`mergeDnsLookups`). */
export async function defaultSubdomainDnsResolver(
  hostname: string,
  signal?: AbortSignal,
  timeoutMs = DEFAULT_DNS_TIMEOUT_MS,
): Promise<DnsLookupResult> {
  if (signal?.aborted) return { cnames: [], addresses: [] }
  const [cname, ipv4, ipv6] = await Promise.all([
    resolveCnameChain(hostname, timeoutMs, signal),
    lookupDnsRecords(resolve4(hostname), timeoutMs),
    lookupDnsRecords(resolve6(hostname), timeoutMs),
  ])
  return mergeDnsLookups(cname, [ipv4, ipv6])
}


/**
 * Duplicate-pass elimination (SPEEDUP-DYAD S1): the scope-review pass (`discovery.subdomains_discovered`,
 * `runDiscoverySubdomainsForRun`) and the Phase-0 pass (`phase0.subdomains_discovered`) query the SAME
 * apexes seconds apart. A clean (no source errors, not aborted, under the candidate cap) per-apex
 * snapshot is reused for `KOVO_SUBDOMAIN_REUSE_TTL_MS` (default 120s, `0` disables, max 10m) when the
 * resolver/fetch dependencies and config are identical. Reuse is refused (fresh pass) whenever it could
 * hide a host the fresh pass would surface: an earlier seed host under the apex that is not excluded now,
 * or an apex whose earlier emission hit `maxCandidates`.
 */
const SUBDOMAIN_REUSE_TTL_MS = 120_000
const SUBDOMAIN_REUSE_MAX_APEXES = 256

interface ApexDiscoverySnapshot {
  at: number
  fetchRef: unknown
  resolverRef: unknown
  configKey: string
  seedHosts: string[]
  wildcard: boolean
  entries: DiscoveredSubdomain[]
}

const recentApexDiscoveries = new Map<string, ApexDiscoverySnapshot>()

function resolveSubdomainReuseTtlMs(envValue = process.env.KOVO_SUBDOMAIN_REUSE_TTL_MS): number {
  const parsed = Number.parseInt((envValue ?? '').trim(), 10)
  if (!Number.isFinite(parsed) || parsed < 0) return SUBDOMAIN_REUSE_TTL_MS
  return Math.min(parsed, 600_000)
}

function subdomainReuseConfigKey(options: SubdomainDiscoveryOptions): string {
  return `${Boolean(options.allowLocal)}|${Math.max(1, Math.min(options.maxCandidates ?? DEFAULT_MAX_CANDIDATES, 200))}`
}

function isHostUnderApex(host: string, apex: string): boolean {
  return host === apex || host.endsWith(`.${apex}`)
}

function seedHostsOf(origins: readonly string[]): Set<string> {
  const hosts = new Set<string>()
  for (const origin of origins) {
    try { hosts.add(normalizeHostname(new URL(origin).hostname)) } catch { /* malformed origin: skipped by the pass itself */ }
  }
  return hosts
}

function cloneDiscoveredSubdomain(entry: DiscoveredSubdomain): DiscoveredSubdomain {
  const cnames = Array.isArray(entry.cnames) ? [...entry.cnames] : { ...entry.cnames }
  return { ...entry, cnames, addresses: [...entry.addresses], ...(entry.sources ? { sources: [...entry.sources] } : {}) }
}

function reuseRecentSubdomainDiscovery(
  origins: readonly string[],
  options: SubdomainDiscoveryOptions,
): SubdomainDiscoveryResult | null {
  const ttlMs = resolveSubdomainReuseTtlMs()
  if (ttlMs <= 0 || options.signal?.aborted) return null
  const allowLocal = Boolean(options.allowLocal)
  const configKey = subdomainReuseConfigKey(options)
  const fetchRef = options.fetchImpl ?? globalThis.fetch
  const resolverRef = options.dnsResolver ?? null
  const now = Date.now()
  const seedHosts = seedHostsOf(origins)
  const skippedOrigins: string[] = []
  const apexToParent = new Map<string, string>()
  for (const origin of origins) {
    let host: string
    try { host = normalizeHostname(new URL(origin).hostname) } catch { skippedOrigins.push(origin); continue }
    const apex = isMultiTenantSaasHost(host) ? null : extractDiscoverableApex(origin, { allowLocal })
    if (!apex) { skippedOrigins.push(origin); continue }
    if (!apexToParent.has(apex)) apexToParent.set(apex, origin)
  }
  if (apexToParent.size === 0) return null
  const snapshots: Array<[string, ApexDiscoverySnapshot]> = []
  for (const apex of apexToParent.keys()) {
    const snap = recentApexDiscoveries.get(apex)
    if (!snap || now - snap.at > ttlMs || snap.configKey !== configKey) return null
    if (snap.fetchRef !== fetchRef || snap.resolverRef !== resolverRef) return null
    if (snap.seedHosts.some(h => !seedHosts.has(h))) return null
    // A wildcard apex snapshot never serves a deeper seed: that seed must re-anchor at itself, never widen.
    if (snap.wildcard && [...seedHosts].some(h => h !== apex && isHostUnderApex(h, apex))) return null
    snapshots.push([apex, snap])
  }
  const seenOrigins = new Set<string>(origins.map(canonicalOriginKey))
  const discovered: DiscoveredSubdomain[] = []
  for (const [apex, snap] of snapshots) {
    const parentOrigin = apexToParent.get(apex)!
    for (const entry of snap.entries) {
      if (seedHosts.has(entry.hostname)) continue
      const origin = formatSubdomainOrigin(entry.hostname, parentOrigin)
      const originKey = canonicalOriginKey(origin)
      if (seenOrigins.has(originKey)) continue
      seenOrigins.add(originKey)
      discovered.push({ ...cloneDiscoveredSubdomain(entry), origin, parentOrigin })
    }
  }
  if (discovered.length > 0 && options.onBatch) {
    try { options.onBatch(discovered) } catch { /* incremental batch consumer errors must never disrupt discovery */ }
  }
  const queriedApexes = [...apexToParent.keys()]
  return {
    discovered,
    queriedApexes,
    skippedOrigins,
    warnings: [],
    wildcardApexes: snapshots.filter(([, snap]) => snap.wildcard).map(([apex]) => apex),
    reusedApexes: queriedApexes,
  }
}

function rememberSubdomainDiscovery(
  origins: readonly string[],
  options: SubdomainDiscoveryOptions,
  result: SubdomainDiscoveryResult,
): SubdomainDiscoveryResult {
  if (resolveSubdomainReuseTtlMs() <= 0 || options.signal?.aborted) return result
  const maxCandidates = Math.max(1, Math.min(options.maxCandidates ?? DEFAULT_MAX_CANDIDATES, 200))
  const seedHosts = [...seedHostsOf(origins)]
  const wildcard = new Set(result.wildcardApexes ?? [])
  const now = Date.now()
  for (const apex of result.queriedApexes) {
    const entries = result.discovered.filter(d => d.apexDomain === apex)
    const unclean = result.warnings.some(w => w.includes(`for ${apex}:`)) || entries.length >= maxCandidates
    recentApexDiscoveries.delete(apex)
    if (unclean) continue
    recentApexDiscoveries.set(apex, {
      at: now,
      fetchRef: options.fetchImpl ?? globalThis.fetch,
      resolverRef: options.dnsResolver ?? null,
      configKey: subdomainReuseConfigKey(options),
      seedHosts: seedHosts.filter(h => isHostUnderApex(h, apex)),
      wildcard: wildcard.has(apex),
      entries: entries.map(cloneDiscoveredSubdomain),
    })
  }
  while (recentApexDiscoveries.size > SUBDOMAIN_REUSE_MAX_APEXES) {
    const oldest = recentApexDiscoveries.keys().next().value
    if (oldest === undefined) break
    recentApexDiscoveries.delete(oldest)
  }
  return result
}

/** Explicit coverage gap of an aborted pass: anchors never queried, and the one interrupted mid-query. */
function abortCoverageWarning(unqueried: readonly string[], interrupted: string | null): string {
  const gaps = [
    ...(interrupted ? [`${interrupted} only partially queried`] : []),
    ...(unqueried.length > 0 ? [`not queried: ${unqueried.join(', ')}`] : []),
  ]
  return `Subdomain discovery aborted; coverage is incomplete (${gaps.join('; ')}).`
}

/**
 * Multi-source resilient passive + wildcard-safe DNS subdomain discovery:
 * - `crt.sh` (15s timeout, 1 fast retry on 429/502/503/504)
 * - Certspotter public issuances API (10s timeout)
 * - HackerTarget hostsearch API (8s timeout)
 * The RFC 4592 wildcard probe of each registrable apex completes BEFORE any CT query: when the apex
 * answers a random never-registered label and the seed is a deeper host, discovery stays anchored at
 * the seed host (CT `%.<seed>`) and never widens to the apex; wildcard-equivalent answers are flagged.
 * Preserves the seed origin's scheme (`http:` / `https:`) and explicit non-default ports
 * (e.g. `:8443`, `:8080`). Skips localhost, IP literals, and PSL private multi-tenant PaaS
 * suffixes with zero network calls; local/internal suffixes (`options.allowLocal`) run the wildcard
 * DNS probe only and never leak internal names to public CT APIs.
 */
export async function discoverSubdomainsForOrigins(
  origins: readonly string[],
  options: SubdomainDiscoveryOptions = {},
): Promise<SubdomainDiscoveryResult> {
  const reused = reuseRecentSubdomainDiscovery(origins, options)
  if (reused) return reused
  const fetchFn = options.fetchImpl ?? fetch
  const ctTimeoutMs = Math.max(500, Math.min(options.ctTimeoutMs ?? DEFAULT_CT_TIMEOUT_MS, 30_000))
  const certspotterTimeoutMs = Math.max(500, Math.min(options.certspotterTimeoutMs ?? DEFAULT_CERTSPOTTER_TIMEOUT_MS, 20_000))
  const hackerTargetTimeoutMs = Math.max(500, Math.min(options.hackerTargetTimeoutMs ?? DEFAULT_HACKERTARGET_TIMEOUT_MS, 20_000))
  const retryDelayMs = Math.max(0, Math.min(options.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS, 3_000))
  const dnsTimeoutMs = Math.max(200, Math.min(options.dnsTimeoutMs ?? DEFAULT_DNS_TIMEOUT_MS, 10_000))
  const dnsConcurrency = Math.max(1, Math.min(options.dnsConcurrency ?? DEFAULT_DNS_CONCURRENCY, 24))
  const maxCandidates = Math.max(1, Math.min(options.maxCandidates ?? DEFAULT_MAX_CANDIDATES, 200))
  const allowLocal = Boolean(options.allowLocal)
  const dnsResolver: SubdomainDnsResolver = options.dnsResolver
    ?? ((host, sig) => defaultSubdomainDnsResolver(host, sig, dnsTimeoutMs))

  const skippedOrigins: string[] = []
  const excludedHosts = new Set<string>()
  const warnings: string[] = []
  const wildcardApexes: string[] = []
  const discovered: DiscoveredSubdomain[] = []
  const seenOrigins = new Set<string>(origins.map(canonicalOriginKey))
  const rawProbeLabel = options.wildcardProbeLabel ?? `kovo-nx-${randomBytes(6).toString('hex')}`
  const pass: ApexDiscoveryPass = {
    options,
    fetchFn,
    dnsResolver,
    ctTimeoutMs,
    certspotterTimeoutMs,
    hackerTargetTimeoutMs,
    retryDelayMs,
    dnsTimeoutMs,
    dnsConcurrency,
    maxCandidates,
    excludedHosts,
    seenOrigins,
    discovered,
    warnings,
    wildcardApexes,
    originKey: canonicalOriginKey,
    extractors: { certspotter: extractCertspotterCandidates, hackerTarget: extractHackerTargetCandidates },
    probeLabel: rawProbeLabel.trim().toLowerCase().replace(/[^a-z0-9-]/g, '') || `kovo-nx-${randomBytes(6).toString('hex')}`,
  }
  // One RFC 4592 probe per anchor per pass, always completed BEFORE any CT query for that anchor.
  const wildcardByAnchor = new Map<string, WildcardDnsProbe>()
  const probeOnce = async (anchor: string): Promise<WildcardDnsProbe> => {
    const cached = wildcardByAnchor.get(anchor)
    if (cached) return cached
    const probe = await probeWildcardDns(pass, anchor)
    wildcardByAnchor.set(anchor, probe)
    return probe
  }
  const apexToParent = new Map<string, string>()
  // `for <anchor>:` marks the anchor unclean so `rememberSubdomainDiscovery` never reuses a fail-closed scope.
  const warnUnresolved = (anchor: string, reason: string): void => {
    const msg = `Wildcard DNS probe for ${anchor}: ${reason}; discovery stays anchored at the seed host.`
    if (!warnings.includes(msg)) warnings.push(msg)
  }

  for (const origin of origins) {
    let seedHost: string
    try {
      const parsed = new URL(origin)
      seedHost = normalizeHostname(parsed.hostname)
      excludedHosts.add(seedHost)
    } catch {
      skippedOrigins.push(origin)
      continue
    }
    if (isMultiTenantSaasHost(seedHost)) {
      skippedOrigins.push(origin)
      continue
    }
    const apex = extractDiscoverableApex(origin, { allowLocal })
    if (!apex) {
      skippedOrigins.push(origin)
      continue
    }
    let anchor = apex
    if (seedHost !== apex) {
      // R2-H-5: Check third-party CNAME ownership on subdomain seeds before using them as discovery anchors.
      try {
        const seedDns = await withTimeout(
          dnsResolver(seedHost, options.signal),
          dnsTimeoutMs,
          { cnames: [], addresses: [] },
        )
        if (!Array.isArray(seedDns.cnames)) {
          warnings.push(`Seed CNAME ownership check for ${seedHost}: ${seedDns.cnames.reason}; ownership unknown.`)
        }
        const seedCnames = Array.isArray(seedDns.cnames) ? seedDns.cnames.map(normalizeHostname).filter(Boolean) : []
        if (classifyThirdPartyCname(seedCnames, seedHost).thirdParty) {
          skippedOrigins.push(origin)
          continue
        }
      } catch {
        // Best-effort DNS check for seed CNAME ownership
      }
      // A wildcard registrable apex (shared-tenant vendor zones such as `*.vendor.example`) keeps
      // discovery anchored strictly at the seed host: siblings under the apex are never widened into.
      // An unresolved probe (DNS error / timeout) fails closed the same way: wildcard status unknown.
      const apexProbe = await probeOnce(apex)
      switch (apexProbe.kind) {
        case 'no_wildcard':
          break
        case 'wildcard':
          if (!wildcardApexes.includes(apex)) wildcardApexes.push(apex)
          anchor = seedHost
          break
        case 'unresolved':
          anchor = seedHost
          warnUnresolved(seedHost, apexProbe.reason)
          break
        default:
          assertNever(apexProbe, 'subdomain-discovery.wildcard-probe')
      }
    }
    if (!apexToParent.has(anchor)) {
      apexToParent.set(anchor, origin)
    }
  }

  // Only anchors whose sources were actually queried are reported; an abort names every other one.
  const queriedApexes: string[] = []
  let interruptedApex: string | null = null
  for (const [anchor, parentOrigin] of apexToParent) {
    if (options.signal?.aborted) break
    const probe = await probeOnce(anchor)
    if (options.signal?.aborted) break
    queriedApexes.push(anchor)
    if (probe.kind === 'unresolved') {
      // Wildcard status unknown: CT leads still surface for review, but the anchor is wildcard-tainted so
      // `applyDiscoveredSubdomainsToRun` never auto-admits a host that may only answer via wildcard DNS.
      warnUnresolved(anchor, probe.reason)
      if (!wildcardApexes.includes(anchor)) wildcardApexes.push(anchor)
    }
    const wildcard = probe.kind === 'wildcard' ? probe.signature : null
    await discoverApexSubdomains(pass, anchor, parentOrigin, wildcard)
    if (options.signal?.aborted) interruptedApex = anchor
  }
  const unqueried = [...apexToParent.keys()].filter(anchor => !queriedApexes.includes(anchor))
  if (interruptedApex || unqueried.length > 0) warnings.push(abortCoverageWarning(unqueried, interruptedApex))

  return rememberSubdomainDiscovery(origins, options, { discovered, queriedApexes, skippedOrigins, warnings, wildcardApexes })
}

export interface RunDiscoverySubdomainsOptions extends SubdomainDiscoveryOptions {
  timeoutMs?: number
}

export interface RunDiscoverySubdomainsResult {
  skipped: boolean
  reason?: string
  discovery: SubdomainDiscoveryResult
  addedOrigins: string[]
  thirdPartyOrigins: string[]
  totalCandidates: number
}

/**
 * Pre-scope-review subdomain discovery for a run:
 * - Skips `local-lab`, `prepared`, localhost, IP literal, and PSL private PaaS seeds with zero network calls.
 * - Discovers live subdomains across multi-source passive CT APIs anchored by the RFC 4592 wildcard probe,
 *   preserving seed scheme and explicit non-default ports.
 * - Persists discovered hosts into `project_assets` and `run.candidates` (unapproved until scope approval)
 *   so the Scope Review screen displays all live subdomains immediately.
 */
export async function runDiscoverySubdomainsForRun(
  storage: Store,
  runId: string,
  options: RunDiscoverySubdomainsOptions = {},
): Promise<RunDiscoverySubdomainsResult> {
  const run = storage.run(runId)
  const detail = storage.projectDetail(run.projectId)
  const { project } = detail

  const skippedRun = (reason: string, skippedOrigins: string[] = []): RunDiscoverySubdomainsResult => ({
    skipped: true,
    reason,
    discovery: { discovered: [], queriedApexes: [], skippedOrigins, warnings: [], wildcardApexes: [] },
    addedOrigins: [],
    thirdPartyOrigins: [],
    totalCandidates: run.candidates.length,
  })

  if (project.environment !== 'public') return skippedRun('non_public_environment')
  if (run.sourceMode === 'prepared') return skippedRun('prepared_source_mode')

  const seedOrigins = [...new Set([
    ...project.seeds,
    ...detail.assets
      .filter(a => !a.thirdParty && !a.dnsSource && !a.source.startsWith('phase0_') && !a.source.startsWith('subdomain_discovery'))
      .map(a => a.origin),
  ])]

  if (!seedOrigins.some(isPublicDiscoverableOrigin)) return skippedRun('no_public_seeds', seedOrigins)

  const timeoutMs = Math.max(500, Math.min(options.timeoutMs ?? DEFAULT_RUN_DISCOVERY_TIMEOUT_MS, 60_000))
  const boundedSignal = combineSignals(options.signal, timeoutMs)

  const addedOrigins: string[] = []
  const thirdPartyOrigins: string[] = []
  const reclassifiedOrigins: string[] = []
  const persistedOrigins = new Set<string>()

  const persistBatch = (batch: DiscoveredSubdomain[], emitBatchEvent: boolean) => {
    const batchAdded: string[] = []
    for (const sub of batch) {
      if (persistedOrigins.has(sub.origin)) continue
      persistedOrigins.add(sub.origin)
      const dnsSource = buildDnsSource(sub)
      const latestRun = storage.run(runId)
      const res = storage.suggestCandidateHost(latestRun, sub.origin, 'subdomain_discovery', sub.thirdParty, dnsSource)
      if (res.reclassified) reclassifiedOrigins.push(sub.origin)
      if (res.added) {
        addedOrigins.push(sub.origin)
        batchAdded.push(sub.origin)
        if (sub.thirdParty) thirdPartyOrigins.push(sub.origin)
      }
    }
    if (emitBatchEvent && batchAdded.length > 0) {
      storage.event(
        runId,
        'discovery.subdomains_batch',
        `Discovered ${batchAdded.length} live ${batchAdded.length === 1 ? 'subdomain' : 'subdomains'} (${addedOrigins.length} total so far).`,
        {
          addedCount: batchAdded.length,
          totalAddedCount: addedOrigins.length,
          addedOrigins: batchAdded,
        },
      )
    }
  }

  const discovery = await discoverSubdomainsForOrigins(seedOrigins, {
    ...options,
    signal: boundedSignal,
    onBatch: batch => {
      persistBatch(batch, true)
      options.onBatch?.(batch)
    },
  })

  // Ensure any remaining entries not already persisted during streaming are recorded
  persistBatch(discovery.discovered, false)

  const finalRun = storage.run(runId)
  storage.event(
    runId,
    'discovery.subdomains_discovered',
    `Subdomain discovery checked ${discovery.queriedApexes.length} apex ${discovery.queriedApexes.length === 1 ? 'domain' : 'domains'}: ${discovery.discovered.length} live (${addedOrigins.length} newly added to scope review, ${thirdPartyOrigins.length} third-party CNAME).`,
    {
      queriedApexes: discovery.queriedApexes,
      skippedOrigins: discovery.skippedOrigins,
      wildcardApexes: discovery.wildcardApexes ?? [],
      discoveredCount: discovery.discovered.length,
      addedCount: addedOrigins.length,
      thirdPartyCount: thirdPartyOrigins.length,
      addedOrigins,
      thirdPartyOrigins,
      reclassifiedOrigins,
      warnings: discovery.warnings,
    },
  )

  return {
    skipped: false,
    discovery,
    addedOrigins,
    thirdPartyOrigins,
    totalCandidates: finalRun.candidates.length,
  }
}
