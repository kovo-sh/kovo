/**
 * Public Suffix List lookups for credential-scope, multi-tenant PaaS refusal,
 * CNAME apex ownership, and canonical scope ranking decisions.
 *
 * The data file (`public-suffix-list.ts`) is the vendored multi-label subset of
 * https://publicsuffix.org/list/public_suffix_list.dat. Rules may be plain
 * (`co.uk`), wildcard (`*.ck`) or exception (`!www.ck`) entries, exactly as in the
 * upstream list. Plain single-label TLDs are covered by the PSL's implicit `*`
 * default rule, so they are not stored.
 *
 * Its one import beside the data says which names are a lab's. ICANN vs. PRIVATE classification comes
 * straight from the upstream PSL section marker kept in the vendored data, so shared
 * platform tenants (`github.io`, `vercel.app`, `fly.dev`, `pages.dev`,
 * `s3.amazonaws.com`, …) are isolated while ICANN multi-part ccTLDs (`co.uk`,
 * `com.au`, `com.co`) resolve accurately.
 */
import { domainToASCII } from 'node:url'
import { secureLabAppOf } from './core/ports/floor-and-load.ts'
import { publicSuffixRules } from './public-suffix-list.ts'

/**
 * Upstream PSL section marker, preserved verbatim by `scripts/vendor-public-suffix.ts`: rules
 * above it come from the ICANN section, rules below it from the PRIVATE section.
 */
const PRIVATE_SECTION_MARKER = '===BEGIN PRIVATE DOMAINS==='

function parseSections(data: string): {
  icann: ReadonlySet<string>
  privateRules: ReadonlySet<string>
} {
  const lines = data
    .split('\n')
    .map(line => line.trim())
    .filter(Boolean)
  const markerIndex = lines.indexOf(PRIVATE_SECTION_MARKER)
  if (markerIndex < 0) {
    throw new Error(
      `public-suffix: vendored list lacks ${PRIVATE_SECTION_MARKER}; run scripts/vendor-public-suffix.ts`,
    )
  }
  return {
    icann: new Set(lines.slice(0, markerIndex)),
    privateRules: new Set(lines.slice(markerIndex + 1)),
  }
}

const { icann: ICANN_RULES, privateRules: PRIVATE_RULES } = parseSections(publicSuffixRules)

const RULES: ReadonlySet<string> = new Set([...ICANN_RULES, ...PRIVATE_RULES])

/**
 * Minimal supplemental multi-tenant roots omitted at the bare 2-label level in upstream PSL
 * (PSL lists `up.railway.app` and 600+ `*.amazonaws.com` sub-rules, while `glitch.me` was
 * never submitted). Checked only by `isMultiTenantPublicSuffix` so pure PSL `registrableDomain`
 * semantics stay 100% faithful to Mozilla PSL.
 */
const SUPPLEMENTAL_MULTI_TENANT_ROOTS: readonly string[] = [
  'amazonaws.com',
  'railway.app',
  'glitch.me',
]

/** Lowercase, strip a trailing dot and convert IDN labels to their ASCII form. */
export function normalizeHostname(hostname: string): string {
  const trimmed = hostname.trim().toLowerCase().replace(/\.+$/, '')
  if (!trimmed) return ''
  if (trimmed.includes(':')) return trimmed // IPv6 literal; never a DNS name
  const ascii = domainToASCII(trimmed)
  return (ascii || trimmed).toLowerCase()
}

/** IPv4/IPv6 literals are never registrable domains. */
export function isIpLiteralHost(hostname: string): boolean {
  const bare = hostname.replace(/^\[|\]$/g, '')
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(bare)) {
    return bare.split('.').every(part => Number(part) <= 255)
  }
  return bare.includes(':') && /^[0-9a-f:.]+$/i.test(bare)
}

interface SuffixMatch {
  labelCount: number
  matchedRule: string | null
  section: 'icann' | 'private'
}

/**
 * Resolve the winning PSL rule for `labels` against a given rule set, following the
 * PSL algorithm: exception rules win, otherwise the longest matching rule, otherwise
 * the implicit `*` default (one label, ICANN section).
 */
function matchPublicSuffix(labels: readonly string[], ruleSet: ReadonlySet<string>): SuffixMatch {
  const n = labels.length
  let bestCount = 1
  let bestRule: string | null = null
  for (let i = 0; i < n; i += 1) {
    const candidate = labels.slice(i).join('.')
    if (ruleSet.has(`!${candidate}`)) {
      const excRule = `!${candidate}`
      return {
        labelCount: Math.max(1, n - i - 1),
        matchedRule: excRule,
        section: PRIVATE_RULES.has(excRule) ? 'private' : 'icann',
      }
    }
    if (ruleSet.has(candidate) && n - i > bestCount) {
      bestCount = n - i
      bestRule = candidate
    }
    if (i < n - 1) {
      const wildRule = `*.${labels.slice(i + 1).join('.')}`
      if (ruleSet.has(wildRule) && n - i > bestCount) {
        bestCount = n - i
        bestRule = wildRule
      }
    }
  }
  return {
    labelCount: bestCount,
    matchedRule: bestRule,
    section: bestRule !== null && PRIVATE_RULES.has(bestRule) ? 'private' : 'icann',
  }
}

function publicSuffixLabelCount(labels: readonly string[]): number {
  return matchPublicSuffix(labels, RULES).labelCount
}

/**
 * Returns `'private'` when `hostname` matches a PSL PRIVATE multi-tenant suffix (or
 * supplemental multi-tenant PaaS root), `'icann'` for standard ICANN TLD/ccTLD hosts,
 * or `null` for empty/IP-literal/single-label inputs.
 */
export function publicSuffixSection(hostname: string): 'icann' | 'private' | null {
  const host = normalizeHostname(hostname)
  if (!host || isIpLiteralHost(host)) return null
  const labels = host.split('.').filter(Boolean)
  if (labels.length < 2) return null
  const match = matchPublicSuffix(labels, RULES)
  if (match.section === 'private') return 'private'
  for (const root of SUPPLEMENTAL_MULTI_TENANT_ROOTS) {
    if (host === root || host.endsWith(`.${root}`)) return 'private'
  }
  return 'icann'
}

/**
 * True when `hostname` is or resides under a PSL PRIVATE multi-tenant suffix
 * (e.g. `vercel.app`, `my-app.vercel.app`, `bar.github.io`, `api.fly.dev`,
 * `d111111abcdef8.cloudfront.net`, `bucket.s3.amazonaws.com`, `acme-svc.a.run.app`).
 * Returns `false` for ICANN multi-part TLDs (`co.uk`, `baz.co.uk`, `com.au`) and
 * ordinary first-party domains.
 */
export function isMultiTenantPublicSuffix(hostname: string): boolean {
  return publicSuffixSection(hostname) === 'private'
}

/**
 * True when `hostname` is itself a public suffix (ICANN or PRIVATE section), e.g.
 * `github.io`, `vercel.app`, `s3.amazonaws.com`, `com.co`. Such hosts are shared
 * tenants: sibling hosts are NOT the same security principal.
 */
export function isPublicSuffixHost(hostname: string): boolean {
  const host = normalizeHostname(hostname)
  if (!host || isIpLiteralHost(host)) return false
  const labels = host.split('.').filter(Boolean)
  return publicSuffixLabelCount(labels) >= labels.length
}

/**
 * Registrable domain (public suffix + one label), or null when `hostname` is an IP
 * literal, a single-label host, or is itself a public/private suffix.
 */
export function registrableDomain(hostname: string): string | null {
  const host = normalizeHostname(hostname)
  if (!host || isIpLiteralHost(host)) return null
  const labels = host.split('.').filter(Boolean)
  if (labels.length < 2) return null
  const suffixCount = publicSuffixLabelCount(labels)
  if (labels.length <= suffixCount) return null
  return labels.slice(-(suffixCount + 1)).join('.')
}

/**
 * Schemeful site of `url` (HTML "obtain a site", port-blind): scheme plus registrable domain, or plus the exact host when
 * it has none (an IP literal, `localhost`, a public suffix). Serialized as Chromium spells a top-level site.
 */
export function schemefulSite(url: Pick<URL, 'protocol' | 'hostname'>): string {
  return `${url.protocol}//${registrableDomain(url.hostname) ?? url.hostname}`
}

/** Whether `a` and `b` are schemefully same-site: `http:` and `https:` of one host are two sites. */
export function isSchemefulSameSite(
  a: Pick<URL, 'protocol' | 'hostname'>,
  b: Pick<URL, 'protocol' | 'hostname'>,
): boolean {
  return schemefulSite(a) === schemefulSite(b)
}

/**
 * ICANN-only registrable domain (ignoring PSL PRIVATE section rules).
 * Useful for identifying the underlying vendor/platform apex of a CNAME target even
 * when the vendor itself is listed in the PSL PRIVATE section (e.g. `hosting.gitbook.io`
 * -> `gitbook.io`, `shops.myshopify.com` -> `myshopify.com`, `d111.cloudfront.net` ->
 * `cloudfront.net`, while `api.acme.co.uk` -> `acme.co.uk`).
 */
export function icannRegistrableDomain(hostname: string): string | null {
  const host = normalizeHostname(hostname)
  if (!host || isIpLiteralHost(host)) return null
  const labels = host.split('.').filter(Boolean)
  if (labels.length < 2) return null
  const suffixCount = matchPublicSuffix(labels, ICANN_RULES).labelCount
  if (labels.length <= suffixCount) return null
  return labels.slice(-(suffixCount + 1)).join('.')
}

/**
 * Canonical PSL-backed registrable apex for either a bare hostname or a full URL/origin
 * (e.g. `https://api.acme.co.uk:8443/v1` -> `acme.co.uk`, `deep.staging.acme.com.au` ->
 * `acme.com.au`, `co.uk` -> `null`, `vercel.app` -> `null`, `127.0.0.1` -> `null`). A lab's secure name has none: its
 * services are as separate as they are under their containers' names, though a browser takes them for one site.
 */
export function registrableApex(hostOrOrigin: string): string | null {
  const raw = hostOrOrigin.trim()
  if (!raw) return null
  let host = raw
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    try {
      host = new URL(raw).hostname
    } catch {
      return null
    }
  } else if (
    raw.includes('/') ||
    (raw.includes(':') && !raw.startsWith('[') && raw.indexOf(':') === raw.lastIndexOf(':'))
  ) {
    host = raw.replace(/\/.*$/, '').replace(/:\d+$/, '')
  }
  const normalized = normalizeHostname(host)
  if (!normalized || normalized === 'localhost' || isIpLiteralHost(normalized)) return null
  if (secureLabAppOf(normalized) !== null) return null
  return registrableDomain(normalized)
}

/**
 * A host that may serve as a credential scope anchor: a registrable domain host
 * (including a tenant host such as `app.example.github.io`, whose registrable domain
 * is `example.github.io`) or an IP literal. Shared suffixes and opaque single-label
 * hosts are rejected because they cannot bound sibling access.
 */
export function isCredentialScopeHost(hostname: string): boolean {
  const host = normalizeHostname(hostname)
  if (!host) return false
  if (isIpLiteralHost(host)) return true
  if (!host.includes('.')) return false
  return registrableDomain(host) !== null
}
