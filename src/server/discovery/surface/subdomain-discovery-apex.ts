import { collectCtHosts, rankAndCapCandidates } from './subdomain-discovery-candidates.ts'
import {
  combineSignals,
  mapWithConcurrency,
  sleepAbortable,
  withTimeout,
} from './subdomain-discovery-dns.ts'
import {
  classifyThirdPartyCname,
  formatSubdomainOrigin,
  isLocalSuffixHost,
  normalizeHostname,
} from './subdomain-discovery-hosts.ts'
import type {
  DiscoveredSubdomain,
  DnsLookupResult,
  SubdomainDiscoveryOptions,
  SubdomainDiscoverySource,
  SubdomainDnsResolver,
} from './subdomain-discovery-types.ts'

const CRT_RETRYABLE_STATUSES = new Set([429, 502, 503, 504])
const DISCOVERY_USER_AGENT = 'Kovo/2 passive subdomain discovery'

/** Candidate extractors that stay on the `subdomain-discovery.ts` facade (default `maxCandidates`), injected per pass. */
export interface ApexCandidateExtractors {
  certspotter: (
    entries: readonly { dns_names?: unknown }[],
    apex: string,
    excludedHosts: ReadonlySet<string>,
    maxCandidates?: number,
  ) => string[]
  hackerTarget: (
    body: string,
    apex: string,
    excludedHosts: ReadonlySet<string>,
    maxCandidates?: number,
  ) => { hosts: string[]; rateLimitedOrError: string | null }
}

/** Pass-wide inputs and accumulators shared by every apex of one `discoverSubdomainsForOrigins` pass. */
export interface ApexDiscoveryPass {
  options: SubdomainDiscoveryOptions
  fetchFn: typeof fetch
  dnsResolver: SubdomainDnsResolver
  ctTimeoutMs: number
  certspotterTimeoutMs: number
  hackerTargetTimeoutMs: number
  retryDelayMs: number
  dnsTimeoutMs: number
  dnsConcurrency: number
  maxCandidates: number
  excludedHosts: Set<string>
  seenOrigins: Set<string>
  discovered: DiscoveredSubdomain[]
  warnings: string[]
  wildcardApexes: string[]
  originKey: (origin: string) => string
  extractors: ApexCandidateExtractors
  /** Random never-registered label probed as `<probeLabel>.<anchor>` (RFC 4592 wildcard check). */
  probeLabel: string
}

/** Sorted DNS answer of the never-registered probe label: any host answering identically is wildcard-only. */
export interface WildcardDnsSignature {
  cnamesKey: string
  addressesKey: string
}

/**
 * RFC 4592 wildcard probe outcome. `unresolved` (resolver threw, timed out, or the pass was aborted) is NOT
 * NXDOMAIN: the zone's wildcard status is unknown, so callers fail closed and never widen past the seed host.
 */
export type WildcardDnsProbe =
  | { kind: 'no_wildcard' }
  | { kind: 'wildcard'; signature: WildcardDnsSignature }
  | { kind: 'unresolved'; reason: string }

/** Distinct timeout fallback so a probe that never answers is never read as an empty (NXDOMAIN) answer. */
const PROBE_TIMED_OUT: unique symbol = Symbol('wildcard-probe-timeout')

/**
 * RFC 4592 wildcard probe for `anchor`: resolves `<probeLabel>.<anchor>` and returns its answer signature
 * when it resolves (the zone has a `*.anchor` wildcard), `no_wildcard` when it answers empty, or
 * `unresolved` when the lookup errors / times out / is aborted. Callers complete this probe for a
 * registrable apex BEFORE any CT widening query so a wildcard or unknown apex never widens past the seed.
 */
export async function probeWildcardDns(
  pass: ApexDiscoveryPass,
  anchor: string,
): Promise<WildcardDnsProbe> {
  const probeHost = `${pass.probeLabel}.${anchor}`
  if (pass.options.signal?.aborted) return { kind: 'unresolved', reason: `${probeHost}: aborted` }
  let probe: DnsLookupResult | typeof PROBE_TIMED_OUT
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    probe = await Promise.race([
      pass.dnsResolver(probeHost, pass.options.signal),
      new Promise<typeof PROBE_TIMED_OUT>(resolve => {
        timer = setTimeout(() => resolve(PROBE_TIMED_OUT), pass.dnsTimeoutMs)
        timer.unref?.()
      }),
    ])
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    return { kind: 'unresolved', reason: `${probeHost}: ${msg}` }
  } finally {
    if (timer) clearTimeout(timer)
  }
  if (probe === PROBE_TIMED_OUT) {
    return { kind: 'unresolved', reason: `${probeHost}: timed out after ${pass.dnsTimeoutMs}ms` }
  }
  if (!Array.isArray(probe.cnames)) {
    // Without the CNAME half there is no signature to compare hosts against: wildcard status is unknown.
    return { kind: 'unresolved', reason: `${probeHost}: CNAME ${probe.cnames.reason}` }
  }
  const probeCnames = probe.cnames.map(normalizeHostname).filter(Boolean)
  const probeAddrs = (probe.addresses ?? []).filter(Boolean)
  if (probeCnames.length === 0 && probeAddrs.length === 0) {
    // A resolver cut short by the abort may answer empty: that is not NXDOMAIN either.
    if (pass.options.signal?.aborted) return { kind: 'unresolved', reason: `${probeHost}: aborted` }
    return { kind: 'no_wildcard' }
  }
  return {
    kind: 'wildcard',
    signature: {
      cnamesKey: [...probeCnames].sort().join(','),
      addressesKey: [...probeAddrs].sort().join(','),
    },
  }
}

interface ApexDiscoveryState {
  pass: ApexDiscoveryPass
  apex: string
  parentOrigin: string
  probeHost: string
  apexErrors: string[]
  dnsInFlight: Map<string, Promise<DnsLookupResult>>
  resolvedDns: Map<string, DnsLookupResult>
  sourcesByHost: Map<string, Set<SubdomainDiscoverySource>>
  discoveredByOrigin: Map<string, DiscoveredSubdomain>
  apexEmittedCount: number
  wildcardProbeSignature: WildcardDnsSignature | null
}

function recordSource(
  state: ApexDiscoveryState,
  hostname: string,
  source: SubdomainDiscoverySource,
): void {
  if (hostname === state.probeHost || state.pass.excludedHosts.has(hostname)) return
  let set = state.sourcesByHost.get(hostname)
  if (!set) {
    set = new Set<SubdomainDiscoverySource>()
    state.sourcesByHost.set(hostname, set)
  }
  set.add(source)
}

function resolveHostCached(state: ApexDiscoveryState, hostname: string): Promise<DnsLookupResult> {
  const { options, dnsResolver, dnsTimeoutMs } = state.pass
  const existing = state.dnsInFlight.get(hostname)
  if (existing) return existing
  const pending = (async (): Promise<DnsLookupResult> => {
    if (options.signal?.aborted) return { cnames: [], addresses: [] }
    try {
      const raw = await withTimeout(dnsResolver(hostname, options.signal), dnsTimeoutMs, {
        cnames: [],
        addresses: [],
      })
      const normalized: DnsLookupResult = {
        cnames: Array.isArray(raw.cnames)
          ? raw.cnames.map(normalizeHostname).filter(Boolean)
          : raw.cnames,
        addresses: (raw.addresses ?? []).filter(Boolean),
      }
      if (!Array.isArray(normalized.cnames)) {
        state.apexErrors.push(`CNAME lookup failed on ${hostname}: ${normalized.cnames.reason}`)
      }
      state.resolvedDns.set(hostname, normalized)
      return normalized
    } catch (err) {
      state.apexErrors.push(`${hostname}: ${err instanceof Error ? err.message : String(err)}`)
      const empty: DnsLookupResult = { cnames: [], addresses: [] }
      state.resolvedDns.set(hostname, empty)
      return empty
    }
  })()
  state.dnsInFlight.set(hostname, pending)
  return pending
}

function isWildcardEquivalentDns(state: ApexDiscoveryState, dns: DnsLookupResult): boolean {
  const signature = state.wildcardProbeSignature
  if (!signature || !Array.isArray(dns.cnames)) return false
  const cnamesKey = [...dns.cnames].sort().join(',')
  const addressesKey = [...dns.addresses].sort().join(',')
  return cnamesKey === signature.cnamesKey && addressesKey === signature.addressesKey
}

/**
 * The single emit builder: ranks the live (resolved, non-empty DNS) subset of `hosts`, emits each new
 * origin once (capped at `maxCandidates` per apex) and streams the new entries through `onBatch`.
 * Already-emitted origins only refresh their `sources` from the per-host source ledger, which always
 * includes `source` because every caller records it before emitting. `source === null` is the final
 * reconciliation pass over every recorded host.
 */
function emitLiveHosts(
  state: ApexDiscoveryState,
  hosts: Iterable<string>,
  source: SubdomainDiscoverySource | null,
): void {
  const { pass, apex, parentOrigin } = state
  const { options, maxCandidates, seenOrigins } = pass
  const liveHosts: string[] = []
  for (const hostname of hosts) {
    if (hostname === state.probeHost || pass.excludedHosts.has(hostname)) continue
    const dns = state.resolvedDns.get(hostname)
    if (!dns) continue
    if (Array.isArray(dns.cnames) && dns.cnames.length === 0 && dns.addresses.length === 0) continue
    liveHosts.push(hostname)
  }
  if (liveHosts.length === 0) return

  const newlyEmitted: DiscoveredSubdomain[] = []
  for (const hostname of rankAndCapCandidates(liveHosts, apex, maxCandidates)) {
    const origin = formatSubdomainOrigin(hostname, parentOrigin)
    const originKey = pass.originKey(origin)
    const recorded = [...(state.sourcesByHost.get(hostname) ?? [])]
    if (source && !recorded.includes(source)) recorded.push(source)
    const existing = state.discoveredByOrigin.get(origin)
    if (existing) {
      existing.sources = recorded
      continue
    }
    if (seenOrigins.has(originKey) || state.apexEmittedCount >= maxCandidates) continue
    const dns = state.resolvedDns.get(hostname)
    if (!dns) continue
    const classification = classifyThirdPartyCname(
      Array.isArray(dns.cnames) ? dns.cnames : [],
      hostname,
    )
    const entry: DiscoveredSubdomain = {
      hostname,
      origin,
      parentOrigin,
      apexDomain: apex,
      cnames: dns.cnames,
      addresses: dns.addresses,
      thirdParty: classification.thirdParty,
      thirdPartyVendor: classification.matchedVendor,
      cnameTarget: classification.cnameTarget,
      ...(isWildcardEquivalentDns(state, dns) ? { wildcardOnly: true } : {}),
      sources: recorded,
    }
    seenOrigins.add(originKey)
    state.discoveredByOrigin.set(origin, entry)
    pass.discovered.push(entry)
    state.apexEmittedCount += 1
    newlyEmitted.push(entry)
  }

  if (newlyEmitted.length > 0 && options.onBatch) {
    try {
      options.onBatch(newlyEmitted)
    } catch {
      // Incremental batch consumer errors must never disrupt discovery
    }
  }
}

async function resolveSourceCandidates(
  state: ApexDiscoveryState,
  hosts: readonly string[],
  source: SubdomainDiscoverySource,
): Promise<void> {
  if (hosts.length === 0) return
  for (const host of hosts) recordSource(state, host, source)
  await mapWithConcurrency(hosts, state.pass.dnsConcurrency, async hostname => {
    if (state.pass.options.signal?.aborted) return
    await resolveHostCached(state, hostname)
  })
  emitLiveHosts(state, hosts, source)
}

/** 1. Primary passive CT source: crt.sh (skipped for local/internal apexes). */
async function runCrtSource(state: ApexDiscoveryState): Promise<void> {
  const { pass, apex, apexErrors } = state
  const { options, fetchFn, ctTimeoutMs } = pass
  if (options.signal?.aborted) return
  const url = `https://crt.sh/?q=%25.${encodeURIComponent(apex)}&output=json&exclude=expired&deduplicate=Y`
  const startedAt = Date.now()
  try {
    let res = await fetchFn(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': DISCOVERY_USER_AGENT,
      },
      signal: combineSignals(options.signal, ctTimeoutMs),
    })
    if (CRT_RETRYABLE_STATUSES.has(res.status) && !options.signal?.aborted) {
      await res.body?.cancel().catch(() => undefined)
      await sleepAbortable(pass.retryDelayMs, options.signal)
      const remainingMs = ctTimeoutMs - (Date.now() - startedAt)
      if (!options.signal?.aborted && remainingMs > 250) {
        res = await fetchFn(url, {
          method: 'GET',
          headers: {
            Accept: 'application/json',
            'User-Agent': DISCOVERY_USER_AGENT,
          },
          signal: combineSignals(options.signal, remainingMs),
        })
      }
    }
    if (!res.ok) {
      apexErrors.push(`crt.sh returned HTTP ${res.status}`)
      return
    }
    const parsed = await res.json().catch(() => null)
    if (!Array.isArray(parsed)) {
      apexErrors.push('crt.sh returned non-array payload')
      return
    }
    const ctHosts = rankAndCapCandidates(
      collectCtHosts(
        parsed as Array<{ name_value?: unknown; common_name?: unknown }>,
        apex,
        pass.excludedHosts,
      ),
      apex,
      pass.maxCandidates,
    )
    await resolveSourceCandidates(state, ctHosts, 'crt.sh')
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'CT lookup failed'
    // kovo-cap: render:source-warning error message preview (operator-facing discovery warning text)
    apexErrors.push(`crt.sh lookup failed: ${msg.slice(0, 120)}`)
  }
}

/** 2. Backup passive CT source: Certspotter public issuances API (skipped for local/internal apexes). */
async function runCertspotterSource(state: ApexDiscoveryState): Promise<void> {
  const { pass, apex, apexErrors } = state
  const { options } = pass
  if (options.signal?.aborted) return
  const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(apex)}&include_subdomains=true&expand=dns_names`
  try {
    const res = await pass.fetchFn(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': DISCOVERY_USER_AGENT,
      },
      signal: combineSignals(options.signal, pass.certspotterTimeoutMs),
    })
    if (!res.ok) {
      apexErrors.push(`certspotter returned HTTP ${res.status}`)
      return
    }
    const parsed = await res.json().catch(() => null)
    if (!Array.isArray(parsed)) {
      apexErrors.push('certspotter returned non-array payload')
      return
    }
    const hosts = pass.extractors.certspotter(
      parsed as Array<{ dns_names?: unknown }>,
      apex,
      pass.excludedHosts,
      pass.maxCandidates,
    )
    await resolveSourceCandidates(state, hosts, 'certspotter')
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Certspotter lookup failed'
    // kovo-cap: render:source-warning error message preview (operator-facing discovery warning text)
    apexErrors.push(`certspotter lookup failed: ${msg.slice(0, 120)}`)
  }
}

/** 3. Backup passive source: HackerTarget hostsearch API (skipped for local/internal apexes). */
async function runHackerTargetSource(state: ApexDiscoveryState): Promise<void> {
  const { pass, apex, apexErrors } = state
  const { options } = pass
  if (options.signal?.aborted) return
  const url = `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(apex)}`
  try {
    const res = await pass.fetchFn(url, {
      method: 'GET',
      headers: {
        Accept: 'text/plain',
        'User-Agent': DISCOVERY_USER_AGENT,
      },
      signal: combineSignals(options.signal, pass.hackerTargetTimeoutMs),
    })
    if (!res.ok) {
      apexErrors.push(`hackertarget returned HTTP ${res.status}`)
      return
    }
    const text = await res.text().catch(() => '')
    const { hosts, rateLimitedOrError } = pass.extractors.hackerTarget(
      text,
      apex,
      pass.excludedHosts,
      pass.maxCandidates,
    )
    if (rateLimitedOrError) {
      apexErrors.push(`hackertarget unavailable (${rateLimitedOrError})`)
      return
    }
    await resolveSourceCandidates(state, hosts, 'hackertarget')
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'HackerTarget lookup failed'
    // kovo-cap: render:source-warning error message preview (operator-facing discovery warning text)
    apexErrors.push(`hackertarget lookup failed: ${msg.slice(0, 120)}`)
  }
}

/**
 * One discovery anchor of a `discoverSubdomainsForOrigins` pass. `wildcard` is the already-completed
 * RFC 4592 probe of `anchor` (`probeWildcardDns`); the three passive CT sources then run concurrently,
 * each streaming live hosts through `onBatch` (wildcard-equivalent answers flagged `wildcardOnly`), then
 * any remaining resolved hosts are reconciled. Local/internal anchors never reach public CT APIs.
 */
export async function discoverApexSubdomains(
  pass: ApexDiscoveryPass,
  apex: string,
  parentOrigin: string,
  wildcard: WildcardDnsSignature | null,
): Promise<void> {
  const state: ApexDiscoveryState = {
    pass,
    apex,
    parentOrigin,
    probeHost: `${pass.probeLabel}.${apex}`,
    apexErrors: [],
    dnsInFlight: new Map<string, Promise<DnsLookupResult>>(),
    resolvedDns: new Map<string, DnsLookupResult>(),
    sourcesByHost: new Map<string, Set<SubdomainDiscoverySource>>(),
    discoveredByOrigin: new Map<string, DiscoveredSubdomain>(),
    apexEmittedCount: 0,
    wildcardProbeSignature: wildcard,
  }
  if (wildcard && !pass.wildcardApexes.includes(apex)) pass.wildcardApexes.push(apex)
  if (isLocalSuffixHost(apex) || pass.options.signal?.aborted) return

  await Promise.all([
    runCrtSource(state),
    runCertspotterSource(state),
    runHackerTargetSource(state),
  ])

  if (state.apexErrors.length > 0) {
    pass.warnings.push(
      `Passive subdomain discovery issues for ${apex}: ${state.apexErrors.join('; ')}.`,
    )
  }

  emitLiveHosts(state, state.sourcesByHost.keys(), null)
}
