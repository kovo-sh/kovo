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
 * Shared subdomain prefix score (higher ranks first) from the prefix relative to its registrable apex: Tier-1 / Tier-2
 * first labels score 700 / 550 minus 40 per extra label (floors 300 / 200); any other prefix scores 440 minus 40 per label
 * (floor 100). Sprawl is a property of the candidate SET (a repeated shape, see `collapseSprawlCandidates`), never of one
 * host, so a lone digit-bearing host is ranked like any other.
 */
export function subdomainPrefixScore(relativePrefix: string): number {
  const labels = relativePrefix.split('.').filter(Boolean)
  const depth = labels.length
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

/** Minimum length at which a hex run reads as a generated identifier (short git SHA) rather than a word. */
const MIN_GENERATED_HEX_RUN_CHARS = 7
/** Minimum length at which a digit run glued to letters reads as a generated counter (`build4821`) not a name (`app1`). */
const MIN_GENERATED_DIGIT_RUN_CHARS = 3

const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
const isHexChar = (ch: string): boolean => isDigit(ch) || (ch >= 'a' && ch <= 'f')
const isSegmentSeparator = (ch: string): boolean => ch === '-' || ch === '.'

/** Replace every digit run of 3+ chars with `#` (`web4821` -> `web#`); short runs stay literal (`app1`, `ns2`). */
function tokenizeLongDigitRuns(run: string): string {
  let out = ''
  let digits = ''
  const flushDigits = () => {
    out += digits.length >= MIN_GENERATED_DIGIT_RUN_CHARS ? '#' : digits
    digits = ''
  }
  for (const ch of run) {
    if (isDigit(ch)) {
      digits += ch
      continue
    }
    flushDigits()
    out += ch
  }
  flushDigits()
  return out
}

/** Shape of one `-`/`.`-delimited segment: an all-digit segment is a counter (`pr-12` -> `pr-#`). */
function segmentShape(segment: string): string {
  if (segment !== '' && [...segment].every(isDigit)) return '#'
  let shape = ''
  let run = ''
  const flush = () => {
    const generatedHex = run.length >= MIN_GENERATED_HEX_RUN_CHARS && [...run].some(isDigit)
    shape += generatedHex ? '#' : tokenizeLongDigitRuns(run)
    run = ''
  }
  for (const ch of segment) {
    if (isHexChar(ch)) {
      run += ch
      continue
    }
    flush()
    shape += ch
  }
  flush()
  return shape
}

/**
 * Structural shape of a subdomain prefix. Generated tokens normalize to `#`: a whole `-`/`.`-delimited all-digit segment
 * (`pr-12` -> `pr-#`, `shard-100` -> `shard-#`), a 3+ digit run (`web4821` -> `web#`), or a 7+ char digit-bearing hex
 * run (`web-3fa9c21` -> `web-#`). A short digit run glued to letters is part of a service name and stays literal, so
 * `app1`/`app2`, `ns1`/`ns2`, `v1.api`/`v2.api` keep distinct shapes. Returns `null` when the prefix carries no
 * generated token. Pure character scan, no vendor naming conventions.
 */
export function sprawlPatternKey(prefix: string): string | null {
  let shape = ''
  let segment = ''
  for (const ch of prefix) {
    if (!isSegmentSeparator(ch)) {
      segment += ch
      continue
    }
    shape += segmentShape(segment) + ch
    segment = ''
  }
  shape += segmentShape(segment)
  return shape === prefix ? null : shape
}

/**
 * Collapse subdomain sprawl: any prefix shape (`sprawlPatternKey`) seen 2+ times in the candidate set is generated
 * sprawl and keeps only its first (highest-ranked) representative; hosts whose shape is unique always survive.
 */
export function collapseSprawlCandidates(
  hosts: readonly string[],
  normalizedApex: string,
): string[] {
  const suffix = `.${normalizedApex}`
  const shapeOf = (host: string): string | null =>
    host.endsWith(suffix) ? sprawlPatternKey(host.slice(0, -suffix.length)) : null
  const shapeCounts = new Map<string, number>()
  for (const host of hosts) {
    const shape = shapeOf(host)
    if (shape !== null) shapeCounts.set(shape, (shapeCounts.get(shape) ?? 0) + 1)
  }
  const keptShapes = new Set<string>()
  const out: string[] = []
  for (const host of hosts) {
    const shape = shapeOf(host)
    if (shape !== null && (shapeCounts.get(shape) ?? 0) >= 2) {
      if (keptShapes.has(shape)) continue
      keptShapes.add(shape)
    }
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
  const cap = Math.max(1, Math.min(Math.floor(maxCandidates), 200))
  const filtered =
    options.collapseSprawl === false ? deduped : collapseSprawlCandidates(deduped, normalizedApex)
  return filtered.slice(0, cap)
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
