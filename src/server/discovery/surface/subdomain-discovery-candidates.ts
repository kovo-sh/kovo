import { normalizeHostname, VALID_HOSTNAME_RE } from './subdomain-discovery-hosts.ts'

/**
 * The ONE high-value first-label vocabulary shared by CT candidate capping (`rankAndCapCandidates`) and Scope Review
 * ranking (`rankScopeAssets`), so a host Scope Review would rank Tier-1 is never dropped by the CT cap before ranking.
 */
const HIGH_VALUE_PREFIX_TIER1: ReadonlySet<string> = new Set([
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
const HIGH_VALUE_PREFIX_TIER2: ReadonlySet<string> = new Set([
  'www',
  'pay',
  'payments',
  'checkout',
  'mcp',
  'cloud',
  'engine',
  'internal',
  'staging',
  'stage',
  'dev',
  'beta',
  'sandbox',
  'studio',
  'web',
  'my',
  'id',
  'identity',
  'token',
  'webhooks',
  'webhook',
  'docs',
  'blog',
  'status',
])

/**
 * Shared subdomain prefix score (higher ranks first) from the prefix relative to its registrable apex: generated preview
 * sprawl sinks to 50; Tier-1 / Tier-2 first labels score 700 / 550 minus 40 per extra label (floors 300 / 200); any other
 * prefix scores 440 minus 40 per label (floor 100).
 */
export function subdomainPrefixScore(relativePrefix: string): number {
  const labels = relativePrefix.split('.').filter(Boolean)
  const depth = labels.length
  if (relativePrefix && sprawlPatternKey(relativePrefix) !== null) return 50
  const first = labels[0] ?? ''
  if (HIGH_VALUE_PREFIX_TIER1.has(first)) return Math.max(300, 700 - Math.max(0, depth - 1) * 40)
  if (HIGH_VALUE_PREFIX_TIER2.has(first)) return Math.max(200, 550 - Math.max(0, depth - 1) * 40)
  return Math.max(100, 440 - depth * 40)
}

export function normalizeCandidateHost(
  raw: string,
  normalizedApex: string,
  excludedHosts: ReadonlySet<string>,
): string | null {
  const suffix = `.${normalizedApex}`
  let host = normalizeHostname(raw)
  if (!host) return null
  if (host.startsWith('*.')) host = host.slice(2)
  if (!host || host.includes('*') || host.includes('@')) return null
  if (!host.endsWith(suffix)) return null
  if (host.length > 253 || !VALID_HOSTNAME_RE.test(host)) return null
  if (excludedHosts.has(host)) return null
  return host
}

export function sprawlPatternKey(prefix: string): string | null {
  const labels = prefix.split('.')
  let changed = false
  const generalized = labels.map(label => {
    if (/^pr-\d+$/.test(label)) {
      changed = true
      return 'pr-*'
    }
    if (/^deploy-preview-\d+$/.test(label)) {
      changed = true
      return 'deploy-preview-*'
    }
    if (/^preview-\d+$/.test(label)) {
      changed = true
      return 'preview-*'
    }
    const numShard = /^([a-z0-9-]+)-\d{3,}$/.exec(label)
    if (numShard) {
      changed = true
      return `${numShard[1]}-*`
    }
    const hexDeploy = /^([a-z0-9-]+)-([0-9a-f]{7,})$/.exec(label)
    if (hexDeploy && /\d/.test(hexDeploy[2])) {
      changed = true
      return `${hexDeploy[1]}-*`
    }
    return label
  })
  return changed ? generalized.join('.') : null
}

/**
 * Collapse repetitive generated preview/shard subdomains (`pr-\d+.*`, `deploy-preview-\d+.*`,
 * `preview-\d+.*`, `[a-z0-9-]+-\d{3,}.*`, hex deploy hashes) to at most 1 representative per
 * pattern so noisy preview deploys never crowd out high-signal first-party hosts.
 */
export function collapseSprawlCandidates(
  hosts: readonly string[],
  normalizedApex: string,
): string[] {
  const suffix = `.${normalizedApex}`
  const seenPatterns = new Set<string>()
  const out: string[] = []
  for (const host of hosts) {
    if (!host.endsWith(suffix)) {
      out.push(host)
      continue
    }
    const prefix = host.slice(0, -suffix.length)
    const key = sprawlPatternKey(prefix)
    if (!key) {
      out.push(host)
      continue
    }
    if (seenPatterns.has(key)) continue
    seenPatterns.add(key)
    out.push(host)
  }
  return out
}

export function rankAndCapCandidates(
  hosts: Iterable<string>,
  normalizedApex: string,
  maxCandidates: number,
  options: { collapseSprawl?: boolean } = {},
): string[] {
  const deduped = [...new Set(hosts)]
  const suffix = `.${normalizedApex}`
  const score = new Map(
    deduped.map(h => [
      h,
      subdomainPrefixScore(h.endsWith(suffix) ? h.slice(0, -suffix.length) : h),
    ]),
  )
  deduped.sort((a, b) => score.get(b)! - score.get(a)! || a.length - b.length || a.localeCompare(b))
  const filtered =
    options.collapseSprawl === false ? deduped : collapseSprawlCandidates(deduped, normalizedApex)
  return filtered.slice(0, Math.max(1, Math.min(Math.floor(maxCandidates), 200)))
}

export function extractOriginHostname(origin: string): string {
  try {
    return normalizeHostname(new URL(origin).hostname)
  } catch {
    return normalizeHostname(
      origin
        .replace(/^https?:\/\//i, '')
        .replace(/\/.*$/, '')
        .replace(/:\d+$/, ''),
    )
  }
}

export function collectCtHosts(
  entries: readonly { name_value?: unknown; common_name?: unknown }[],
  normalizedApex: string,
  excludedHosts: ReadonlySet<string>,
): string[] {
  const found = new Set<string>()
  const consider = (raw: string) => {
    for (const piece of raw.split(/[\r\n\s,]+/)) {
      const host = normalizeCandidateHost(piece, normalizedApex, excludedHosts)
      if (host) found.add(host)
    }
  }
  for (const entry of entries) {
    if (typeof entry?.name_value === 'string') consider(entry.name_value)
    if (typeof entry?.common_name === 'string') consider(entry.common_name)
  }
  return [...found]
}
